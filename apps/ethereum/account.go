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
	"github.com/MixinNetwork/safe/apps/bitcoin"
	"github.com/MixinNetwork/safe/apps/ethereum/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

// SafeAccountPrefix identifies EVM account proposals and responses.
const SafeAccountPrefix = "MSA"

type GnosisSafe struct {
	Sequence uint32
	Address  string
}

func (gs *GnosisSafe) Marshal() []byte {
	enc := mc.NewEncoder()
	enc.Write([]byte(SafeAccountPrefix))
	enc.WriteUint32(gs.Sequence)
	bitcoin.WriteBytes(enc, []byte(gs.Address))
	return enc.Bytes()
}

func UnmarshalGnosisSafe(extra []byte) (*GnosisSafe, error) {
	payload, ok := bytes.CutPrefix(extra, []byte(SafeAccountPrefix))
	if !ok {
		return nil, fmt.Errorf("invalid EVM account prefix")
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
	gs := &GnosisSafe{Sequence: sequence, Address: string(addr)}
	if len(addr) != 42 || !common.IsHexAddress(gs.Address) || sequence == 0 ||
		sequence > uint32(TimeLockMaximum/time.Hour) || !bytes.Equal(gs.Marshal(), extra) {
		return nil, fmt.Errorf("invalid safe account encoding")
	}
	return gs, nil
}

func BuildGnosisSafe(holder, signer, observer string, lock time.Duration, chain byte) (*GnosisSafe, error) {
	safe, err := newAtomicSafe(holder, signer, observer, lock, chain)
	if err != nil {
		return nil, err
	}
	return &GnosisSafe{Sequence: safe.hours, Address: safe.address.Hex()}, nil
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

func predictSafeAddress(initializer []byte) common.Address {
	salt := crypto.Keccak256Hash(crypto.Keccak256(initializer), common.FromHex(predeterminedSaltNonce))
	code := append(common.FromHex(accountContractCode), packSafeArguments(EthereumSafeL2Address)...)
	return crypto.CreateAddress2(common.HexToAddress(EthereumSafeProxyFactoryAddress), salt, crypto.Keccak256(code))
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

func GetSafeLastTxTime(ctx context.Context, chainId int64, rpc, address string, height int64) (time.Time, error) {
	if height < 0 {
		return time.Time{}, fmt.Errorf("invalid block height %d", height)
	}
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

	opt := &bind.CallOpts{Context: ctx}
	if height > 0 {
		now, err := conn.BlockNumber(ctx)
		if err != nil {
			return time.Time{}, err
		}
		if now < uint64(height) {
			return time.Time{}, fmt.Errorf("block height %d exceeds node height %d", height, now)
		}
		opt.BlockNumber = big.NewInt(height)
	}

	addr := common.HexToAddress(address)
	timestamp, err := abi.SafeLastTxTime(opt, addr)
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
