package ethereum

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"math/big"
	"sort"
	"strings"
	"time"

	mc "github.com/MixinNetwork/mixin/common"
	"github.com/MixinNetwork/mixin/logger"
	"github.com/MixinNetwork/safe/apps/bitcoin"
	"github.com/MixinNetwork/safe/apps/ethereum/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// create a gnosis safe contract with 2/3 multisig
// with safe guard to do time lock of observer
// with deploy2 to determine exact contract address

const (
	SafeVersionLegacy = 1
	SafeVersionAtomic = 2
	atomicPrefix      = "MSA"
)

type GnosisSafe struct {
	Version     byte
	SetupHash   string
	Sequence    uint32
	Address     string
	RequestHash string
}

func (gs *GnosisSafe) Marshal() []byte {
	enc := mc.NewEncoder()
	hash := gs.RequestHash
	switch gs.Version {
	case SafeVersionLegacy:
	case SafeVersionAtomic:
		enc.Write([]byte(atomicPrefix))
		enc.Write([]byte{gs.Version})
		hash = gs.SetupHash
	default:
		panic(gs.Version)
	}
	enc.WriteUint32(gs.Sequence)
	bitcoin.WriteBytes(enc, []byte(gs.Address))
	bitcoin.WriteBytes(enc, []byte(hash))
	return enc.Bytes()
}

// IsAtomicSafe reads only the version tag from a stored proposal or account.
func IsAtomicSafe(extra []byte) bool {
	return len(extra) > len(atomicPrefix) && bytes.HasPrefix(extra, []byte(atomicPrefix)) && extra[len(atomicPrefix)] == SafeVersionAtomic
}

func UnmarshalGnosisSafe(extra []byte) (*GnosisSafe, error) {
	// Only stored proposals carry a version. Legacy records start with a
	// 32-bit timelock of at most 8760 hours, so the prefix is unambiguous.
	version := byte(SafeVersionLegacy)
	payload := extra
	if tagged, ok := bytes.CutPrefix(extra, []byte(atomicPrefix)); ok {
		if len(tagged) == 0 || tagged[0] != SafeVersionAtomic {
			return nil, fmt.Errorf("unsupported safe version")
		}
		version, payload = tagged[0], tagged[1:]
	}
	dec := mc.NewDecoder(payload)
	sequence, err := dec.ReadUint32()
	if err != nil {
		return nil, err
	}
	addr, err := dec.ReadBytes()
	if err != nil {
		return nil, err
	}
	hash, err := dec.ReadBytes()
	if err != nil {
		return nil, err
	}
	gs := &GnosisSafe{Version: version, Sequence: sequence, Address: string(addr)}
	if version == SafeVersionAtomic {
		gs.SetupHash = string(hash)
	} else {
		gs.RequestHash = string(hash)
	}
	_, err = hex.DecodeString(string(hash))
	if err != nil || len(hash) != 64 || len(addr) != 42 || !common.IsHexAddress(gs.Address) ||
		sequence == 0 || sequence > uint32(TimeLockMaximum/time.Hour) || !bytes.Equal(gs.Marshal(), extra) {
		return nil, fmt.Errorf("invalid safe account encoding")
	}
	return gs, nil
}

func BuildGnosisSafe(ctx context.Context, rpc, holder, signer, observer, rid string, lock time.Duration, chain byte) (*GnosisSafe, *SafeTransaction, error) {
	owners, _ := GetSortedSafeOwners(holder, signer, observer)
	safeAddress := GetSafeAccountAddress(owners, 2).Hex()
	ob, err := ParseEthereumCompressedPublicKey(observer)
	if err != nil {
		return nil, nil, fmt.Errorf("ethereum.ParseEthereumCompressedPublicKey(%s) => %v %v", observer, ob, err)
	}

	if lock < TimeLockMinimum || lock > TimeLockMaximum {
		return nil, nil, fmt.Errorf("time lock out of range %s", lock.String())
	}
	sequence := lock / time.Hour

	chainID := GetEvmChainID(int64(chain))
	t, err := CreateEnableGuardTransaction(ctx, chainID, rid, safeAddress, ob.Hex(), new(big.Int).SetUint64(uint64(sequence)))
	logger.Printf("CreateEnableGuardTransaction(%d, %s, %s, %s, %d) => %v", chainID, rid, safeAddress, ob.Hex(), sequence, err)
	if err != nil {
		return nil, nil, err
	}

	return &GnosisSafe{
		Version:     SafeVersionLegacy,
		Sequence:    uint32(sequence),
		Address:     safeAddress,
		RequestHash: t.RequestHash,
	}, t, nil
}

func GetSortedSafeOwners(holder, signer, observer string) ([]string, []string) {
	var owners []string
	for _, pub := range []string{holder, signer, observer} {
		addr, err := ParseEthereumCompressedPublicKey(pub)
		if err != nil {
			panic(pub)
		}
		owners = append(owners, addr.Hex())
	}
	sort.Slice(owners, func(i, j int) bool { return common.HexToAddress(owners[i]).Cmp(common.HexToAddress(owners[j])) == -1 })
	addressMap := make(map[string]int)
	for i, a := range owners {
		addressMap[a] = i
	}

	pubs := make([]string, 3)
	for _, pub := range []string{holder, signer, observer} {
		addr, _ := ParseEthereumCompressedPublicKey(pub)
		index := addressMap[addr.Hex()]
		pubs[index] = pub
	}
	return owners, pubs
}

func GetOrDeploySafeAccount(ctx context.Context, rpc, key string, chainId int64, owners []string, threshold int64, timelock, observerIndex int64, tx *SafeTransaction) (*common.Address, error) {
	addr := GetSafeAccountAddress(owners, threshold)

	isGuarded, isDeployed, err := CheckSafeAccountDeployed(ctx, chainId, rpc, addr.String())
	if err != nil {
		return nil, err
	}
	if !isDeployed {
		err = DeploySafeAccount(ctx, rpc, key, chainId, owners, threshold)
		if err != nil {
			return nil, err
		}
	}
	if !isGuarded {
		etx, err := tx.BuildTransaction(ctx, rpc, key)
		if err != nil {
			return nil, err
		}
		err = SendAndWaitMined(ctx, rpc, etx)
		if err != nil {
			return nil, err
		}
	}
	return &addr, nil
}

func GetSafeAccountGuard(ctx context.Context, chainId int64, rpc, address string) (string, error) {
	conn, abi, err := safeInit(ctx, chainId, rpc, address)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	bGuardOffset, err := hex.DecodeString(guardStorageSlot[2:])
	if err != nil {
		return "", err
	}
	bGuard, err := abi.GetStorageAt(&bind.CallOpts{Context: ctx}, new(big.Int).SetBytes(bGuardOffset), new(big.Int).SetInt64(1))
	if err != nil {
		if strings.Contains(err.Error(), "no contract code at given address") {
			return "", nil
		}
		return "", err
	}
	guardAddress := common.BytesToAddress(bGuard)
	return guardAddress.Hex(), nil
}

func CheckSafeAccountDeployed(ctx context.Context, chainId int64, rpc, address string) (bool, bool, error) {
	guardAddress, err := GetSafeAccountGuard(ctx, chainId, rpc, address)
	if err != nil {
		return false, false, err
	}
	switch guardAddress {
	case "":
		return false, false, nil
	case EthereumEmptyAddress:
		return false, true, nil
	default:
		return true, true, nil
	}
}

func GetSafeAccountAddress(owners []string, threshold int64) common.Address {
	sort.Slice(owners, func(i, j int) bool { return common.HexToAddress(owners[i]).Cmp(common.HexToAddress(owners[j])) == -1 })

	return predictSafeAddress(getInitializer(owners, threshold))
}

func predictSafeAddress(initializer []byte) common.Address {
	salt := crypto.Keccak256Hash(crypto.Keccak256(initializer), common.FromHex(predeterminedSaltNonce))
	code := append(common.FromHex(accountContractCode), packSafeArguments(EthereumSafeL2Address)...)
	return crypto.CreateAddress2(common.HexToAddress(EthereumSafeProxyFactoryAddress), salt, crypto.Keccak256(code))
}

func DeploySafeAccount(ctx context.Context, rpc, key string, chainId int64, owners []string, threshold int64) error {
	conn, factory, err := factoryInit(ctx, rpc)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = deploySafeProxy(ctx, conn, factory, key, chainId, getInitializer(owners, threshold))
	return err
}

func deploySafeProxy(ctx context.Context, conn *ethclient.Client, factory *abi.ProxyFactory, key string, chainId int64, initializer []byte) (*types.Receipt, error) {
	signer, err := SignerInit(ctx, conn, key, chainId)
	if err != nil {
		return nil, err
	}
	nonce := new(big.Int).SetBytes(common.FromHex(predeterminedSaltNonce))
	t, err := factory.CreateProxyWithNonce(signer, common.HexToAddress(EthereumSafeL2Address), initializer, nonce)
	if err != nil {
		return nil, err
	}
	// The factory binding has already submitted the deployment transaction.
	return WaitMinedSuccess(ctx, conn, t)
}

func GetSafeLastTxTime(ctx context.Context, chainId int64, rpc, address string) (time.Time, error) {
	guardAddress, err := GetSafeAccountGuard(ctx, chainId, rpc, address)
	if err != nil {
		return time.Time{}, err
	}
	switch guardAddress {
	case "", EthereumEmptyAddress:
		panic(fmt.Errorf("safe %s is not deployed or guard is not enabled", address))
	}

	conn, abi, err := guardInit(ctx, rpc, guardAddress)
	if err != nil {
		return time.Time{}, err
	}
	defer conn.Close()

	addr := common.HexToAddress(address)
	timestamp, err := abi.SafeLastTxTime(&bind.CallOpts{Context: ctx}, addr)
	if err != nil {
		return time.Time{}, err
	}
	t := time.Unix(timestamp.Int64(), 0)
	return t, nil
}

func VerifyHolderKey(public string) error {
	_, err := ParseEthereumCompressedPublicKey(public)
	return err
}

// checkRecovery indicates whether the signature recovery byte must carry
// the eth_sign format (v = 31/32) required by the Gnosis Safe contract.
// It must be true for any signature that will end up inside a safe
// transaction, and false for message only signatures and for raw signer
// signatures that have not been processed with ProcessSignature yet.
func VerifyMessageSignature(public string, msg, sig []byte, checkRecovery bool) error {
	hash := HashMessageForSignature(hex.EncodeToString(msg))
	return VerifyHashSignature(public, hash, sig, checkRecovery)
}

func VerifyHashSignature(public string, hash, sig []byte, checkRecovery bool) error {
	if len(sig) != 65 {
		return fmt.Errorf("invalid ethereum signature length %d", len(sig))
	}
	pub, err := hex.DecodeString(public)
	if err != nil {
		return fmt.Errorf("decode ethereum public key: %w", err)
	}
	if !crypto.VerifySignature(pub, hash, sig[:64]) {
		return fmt.Errorf("invalid ethereum signature")
	}

	if checkRecovery {
		switch sig[64] {
		case 31, 32: // gnosis safe only accept signature recovery byte 31/32
		default:
			return fmt.Errorf("invalid ethereum signature recovery id %d", sig[64])
		}
		recoverySig := append([]byte(nil), sig...)
		recoverySig[64] -= 31 // Gnosis 31/32 -> go-ethereum 0/1

		recovered, err := crypto.SigToPub(hash, recoverySig)
		if err != nil {
			return fmt.Errorf("recover ethereum signature: %w", err)
		}
		if !bytes.Equal(crypto.CompressPubkey(recovered), pub) {
			return fmt.Errorf("ethereum signature recovery id does not match signer")
		}
	}
	return nil
}

func ParseEthereumCompressedPublicKey(public string) (*common.Address, error) {
	pub, err := hex.DecodeString(public)
	if err != nil {
		return nil, err
	}

	publicKey, err := crypto.DecompressPubkey(pub)
	if err != nil {
		return nil, err
	}

	addr := crypto.PubkeyToAddress(*publicKey)
	return &addr, nil
}

func FetchSafeNonce(ctx context.Context, chainId int64, rpc, address string, height int64) (int64, error) {
	if height < 0 {
		return 0, fmt.Errorf("invalid block height %d", height)
	}
	conn, abi, err := safeInit(ctx, chainId, rpc, address)
	if err != nil {
		return 0, err
	}
	defer conn.Close()

	now, err := conn.BlockNumber(ctx)
	if err != nil {
		return 0, err
	}
	if now < uint64(height) {
		return 0, fmt.Errorf("block height %d exceeds node height %d", height, now)
	}

	opt := &bind.CallOpts{Context: ctx}
	if height > 0 {
		opt.BlockNumber = big.NewInt(height)
	}
	nonce, err := abi.Nonce(opt)
	if err != nil {
		return 0, err
	}
	if !nonce.IsInt64() || nonce.Sign() < 0 {
		return 0, fmt.Errorf("safe nonce exceeds int64: %s", nonce)
	}
	return nonce.Int64(), nil
}

func FetchBalanceFromKey(ctx context.Context, rpc, key string) (*big.Int, error) {
	addr, err := PrivToAddress(key)
	if err != nil {
		return nil, err
	}
	client, err := ethclient.DialContext(ctx, rpc)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	balance, err := client.BalanceAt(ctx, *addr, nil)
	if err != nil {
		return nil, err
	}
	return balance, nil
}

func getInitializer(owners []string, threshold int64) []byte {
	blankAddress := common.HexToAddress(EthereumEmptyAddress)
	handlerAddress := common.HexToAddress(EthereumCompatibilityFallbackHandlerAddress)
	initializer := packSetupArguments(
		owners, threshold, nil, blankAddress, handlerAddress, blankAddress, blankAddress, big.NewInt(0),
	)
	return initializer
}
