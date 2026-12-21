package ethereum

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"time"

	"github.com/MixinNetwork/safe/apps/ethereum/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/gofrs/uuid/v5"
)

var ErrAtomicSetupMismatch = errors.New("atomic setup mismatch")

// AtomicSafe holds the account state needed for deployment and on-chain checks.
type AtomicSafe struct {
	chainID  int64
	owners   []common.Address
	observer common.Address
	hours    uint32
	address  common.Address
}

type AtomicSetup struct {
	*AtomicSafe
	initializer []byte
	hash        common.Hash
}

func atomicOwnerAddresses(holder, signer, observer string) ([]common.Address, error) {
	owners := make([]common.Address, 0, 3)
	for _, pub := range []string{holder, signer, observer} {
		owner, err := ParseEthereumCompressedPublicKey(pub)
		if err != nil {
			return nil, err
		}
		owners = append(owners, *owner)
	}
	return owners, nil
}

func newAtomicSafe(owners []common.Address, lock time.Duration, chain byte) *AtomicSafe {
	observer := owners[2]
	slices.SortFunc(owners, common.Address.Cmp)
	return &AtomicSafe{
		chainID:  GetEvmChainID(int64(chain)),
		hours:    uint32(lock / time.Hour),
		owners:   owners,
		observer: observer,
	}
}

func validateAtomicSafeConfig(owners []common.Address, lock time.Duration) error {
	if lock < TimeLockMinimum || lock > TimeLockMaximum || lock%time.Hour != 0 {
		return fmt.Errorf("time lock out of range %s", lock)
	}
	sentinel := common.HexToAddress(safeSentinelOwnerAddress)
	for _, owner := range owners {
		if owner.Cmp(sentinel) <= 0 {
			return fmt.Errorf("reserved safe owner address %s", owner)
		}
	}
	if owners[0] == owners[1] || owners[0] == owners[2] || owners[1] == owners[2] {
		return fmt.Errorf("duplicate safe owner addresses")
	}
	return nil
}

// LoadAtomicSafe reconstructs and verifies the predicted Safe address.
func LoadAtomicSafe(holder, signer, observer, address string, lock time.Duration, chain byte) (*AtomicSafe, error) {
	if !common.IsHexAddress(address) {
		return nil, fmt.Errorf("invalid safe address %s", address)
	}
	owners, err := atomicOwnerAddresses(holder, signer, observer)
	if err != nil {
		return nil, err
	}
	err = validateAtomicSafeConfig(owners, lock)
	if err != nil {
		return nil, err
	}
	safe := newAtomicSafe(owners, lock, chain)
	predicted := predictSafeAddress(safe.buildInitializer())
	if common.HexToAddress(address) != predicted {
		return nil, fmt.Errorf("safe address mismatch: got %s, expected %s", address, predicted)
	}
	safe.address = predicted
	return safe, nil
}

func (s *AtomicSafe) buildInitializer() []byte {
	owners := make([]string, len(s.owners))
	for i, owner := range s.owners {
		owners[i] = owner.Hex()
	}
	// MultiSendCallOnly v1.5.0 resolves a zero CALL target to the new proxy.
	// Embedding the proxy itself here would make CREATE2 prediction circular.
	self := &SafeTransaction{SafeAddress: EthereumEmptyAddress}
	data := self.buildEnableGuardData(s.observer.Hex(), big.NewInt(int64(s.hours)))
	return packSetupArguments(owners, 2, data, common.HexToAddress(EthereumMultiSendCallOnlyAddress),
		common.HexToAddress(EthereumCompatibilityFallbackHandlerAddress), common.Address{}, common.Address{}, big.NewInt(0))
}

// BuildAtomicSetup predicts the address and records the configuration for a new proposal.
func BuildAtomicSetup(holder, signer, observer, requestID string, lock time.Duration, chain byte) (*AtomicSetup, error) {
	owners, err := atomicOwnerAddresses(holder, signer, observer)
	if err != nil {
		return nil, err
	}
	err = validateAtomicSafeConfig(owners, lock)
	if err != nil {
		return nil, err
	}
	holderAddress, signerAddress := owners[0], owners[1]
	setup := &AtomicSetup{AtomicSafe: newAtomicSafe(owners, lock, chain)}
	setup.initializer = setup.buildInitializer()
	setup.address = predictSafeAddress(setup.initializer)
	id := uuid.Must(uuid.FromString(requestID))
	setup.hash = crypto.Keccak256Hash([]byte("Mixin Safe Atomic Setup"), []byte{SafeVersionAtomic},
		big.NewInt(setup.chainID).FillBytes(make([]byte, 32)), id.Bytes(), setup.address.Bytes(),
		holderAddress.Bytes(), signerAddress.Bytes(), setup.observer.Bytes(),
		crypto.Keccak256(setup.initializer), common.FromHex(EthereumSafeProxyFactoryAddress),
		common.FromHex(EthereumSafeL2Address), common.FromHex(predeterminedSaltNonce))
	return setup, nil
}

func (s *AtomicSetup) Account() *GnosisSafe {
	return &GnosisSafe{Version: SafeVersionAtomic, Sequence: s.hours, Address: s.address.Hex(), SetupHash: hex.EncodeToString(s.hash[:])}
}

// VerifyAtomicApproval reconstructs the Guard message signed by the original SDK
// using the Atomic Safe address. The Guard transaction is never broadcast.
func VerifyAtomicApproval(ctx context.Context, holder, observer, requestID, address string, lock time.Duration, chain byte, signature []byte) error {
	observerAddress, err := ParseEthereumCompressedPublicKey(observer)
	if err != nil {
		return err
	}
	chainID := GetEvmChainID(int64(chain))
	hours := big.NewInt(int64(lock / time.Hour))
	guard, err := CreateEnableGuardTransaction(ctx, chainID, requestID, address, observerAddress.Hex(), hours)
	if err != nil {
		return err
	}
	return VerifyMessageSignature(holder, guard.Message, signature, true)
}

// GetOrDeployAtomicSafe deploys the Safe if needed and verifies its full
// initial setup state, including when code already exists on-chain.
func GetOrDeployAtomicSafe(ctx context.Context, rpc, key, holder, signer, observer, address string, lock time.Duration, chain byte) error {
	s, err := LoadAtomicSafe(holder, signer, observer, address, lock, chain)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	conn, factory, err := factoryInit(ctx, rpc)
	if err != nil {
		return err
	}
	defer conn.Close()
	err = verifySetupChain(ctx, conn, s.chainID)
	if err != nil {
		return err
	}
	code, err := conn.CodeAt(ctx, s.address, nil)
	if err != nil {
		return err
	}
	if len(code) > 0 {
		height, err := conn.BlockNumber(ctx)
		if err != nil {
			return err
		}
		return s.verify(ctx, conn, height)
	}
	receipt, err := deploySafeProxy(ctx, conn, factory, key, s.chainID, s.buildInitializer())
	if err != nil {
		return err
	}
	if receipt.BlockNumber == nil || !receipt.BlockNumber.IsUint64() {
		return fmt.Errorf("invalid deployment block for safe %s", s.address)
	}
	return s.verify(ctx, conn, receipt.BlockNumber.Uint64())
}

func (s *AtomicSafe) VerifyAt(ctx context.Context, rpc string, height uint64) error {
	conn, _, err := safeInit(ctx, s.chainID, rpc, s.address.Hex())
	if err != nil {
		return err
	}
	defer conn.Close()
	return s.verify(ctx, conn, height)
}

// Read both sides of the registration at one block. A guard mapping alone
// does not establish that the proxy actually invokes the guard.
func (s *AtomicSafe) verify(ctx context.Context, conn *ethclient.Client, height uint64) error {
	block := new(big.Int).SetUint64(height)
	opts := &bind.CallOpts{Context: ctx, BlockNumber: block}
	guardAddress := common.HexToAddress(EthereumSafeGuardAddress)
	for _, slot := range []struct {
		key     common.Hash
		address common.Address
	}{
		{common.Hash{}, common.HexToAddress(EthereumSafeL2Address)},
		{common.HexToHash(guardStorageSlot), guardAddress},
	} {
		word, err := conn.StorageAt(ctx, s.address, slot.key, block)
		if err != nil {
			return err
		}
		if len(word) != 32 || common.BytesToHash(word) != common.BytesToHash(slot.address.Bytes()) {
			return fmt.Errorf("%w: safe %s unexpected slot %s at %d", ErrAtomicSetupMismatch, s.address, slot.key, height)
		}
	}
	safe, err := abi.NewGnosisSafe(s.address, conn)
	if err != nil {
		return err
	}
	owners, err := safe.GetOwners(opts)
	if err != nil {
		return err
	}
	if !slices.Equal(owners, s.owners) {
		return fmt.Errorf("%w: safe %s unexpected owners", ErrAtomicSetupMismatch, s.address)
	}
	threshold, err := safe.GetThreshold(opts)
	if err != nil {
		return err
	}
	if threshold.Cmp(big.NewInt(2)) != 0 {
		return fmt.Errorf("%w: safe %s unexpected threshold %s", ErrAtomicSetupMismatch, s.address, threshold)
	}
	nonce, err := safe.Nonce(opts)
	if err != nil {
		return err
	}
	if nonce.Sign() != 0 {
		return fmt.Errorf("%w: safe %s unexpected initial nonce %s", ErrAtomicSetupMismatch, s.address, nonce)
	}
	guard, err := abi.NewMixinSafeGuard(guardAddress, conn)
	if err != nil {
		return err
	}
	observer, err := guard.SafeObserver(opts, s.address)
	if err != nil {
		return err
	}
	if observer != s.observer {
		return fmt.Errorf("%w: safe %s unexpected observer %s", ErrAtomicSetupMismatch, s.address, observer)
	}
	lock, err := guard.SafeTimelock(opts, s.address)
	if err != nil {
		return err
	}
	if lock.Cmp(big.NewInt(int64(s.hours))) != 0 {
		return fmt.Errorf("%w: safe %s unexpected timelock %s", ErrAtomicSetupMismatch, s.address, lock)
	}
	last, err := guard.SafeLastTxTime(opts, s.address)
	if err != nil {
		return err
	}
	if last.Sign() <= 0 {
		return fmt.Errorf("%w: safe %s missing guard timestamp", ErrAtomicSetupMismatch, s.address)
	}
	return nil
}
