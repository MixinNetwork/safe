package ethereum

import (
	"context"
	"crypto/ecdsa"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"strings"
	"time"

	"github.com/MixinNetwork/mixin/logger"
	"github.com/MixinNetwork/safe/apps/ethereum/abi"
	"github.com/MixinNetwork/safe/util"
	ga "github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"github.com/gofrs/uuid/v5"
	"github.com/shopspring/decimal"
)

const (
	ChainEthereum = 2
	chainMVM      = 4
	ChainPolygon  = 6

	ValuePrecision = 18
	ValueDust      = 100000000000000

	MaxAssetsCount = 256

	TimeLockMinimum = time.Hour * 1
	TimeLockMaximum = time.Hour * 24 * 365

	operationTypeCall         = 0
	operationTypeDelegateCall = 1

	TypeETHTx       = 1
	TypeERC20Tx     = 2
	TypeMultiSendTx = 3

	EthereumEmptyAddress                        = "0x0000000000000000000000000000000000000000"
	safeSentinelOwnerAddress                    = "0x0000000000000000000000000000000000000001"
	EthereumSafeProxyFactoryAddress             = "0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67"
	EthereumSafeL2Address                       = "0x29fcB43b46531BcA003ddC8FCB67FFE91900C762"
	EthereumCompatibilityFallbackHandlerAddress = "0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99"
	EthereumMultiSendAddress                    = "0x38869bf66a61cF6bDB996A6aE40D5853Fd43B526"
	EthereumMultiSendCallOnlyAddress            = "0xA83c336B20401Af773B6219BA5027174338D1836"
	multiSendCallOnlyCodeHash                   = "0xcdbdcec38d2f1c7d961b0029ff8416b7e86e9974d6f0e9c9580c7d17fcfb6663"
	EthereumSafeGuardAddress                    = "0xA8Dfb37ba1f98171eDE39Ac5C48eCb5BF23F78a4"

	predeterminedSaltNonce  = "0xb1073742015cbcf5a3a4d9d1ae33ecf619439710b89475f92e2abd2117e90f90"
	accountContractCode     = "0x608060405234801561001057600080fd5b506040516101e63803806101e68339818101604052602081101561003357600080fd5b8101908080519060200190929190505050600073ffffffffffffffffffffffffffffffffffffffff168173ffffffffffffffffffffffffffffffffffffffff1614156100ca576040517f08c379a00000000000000000000000000000000000000000000000000000000081526004018080602001828103825260228152602001806101c46022913960400191505060405180910390fd5b806000806101000a81548173ffffffffffffffffffffffffffffffffffffffff021916908373ffffffffffffffffffffffffffffffffffffffff1602179055505060ab806101196000396000f3fe608060405273ffffffffffffffffffffffffffffffffffffffff600054167fa619486e0000000000000000000000000000000000000000000000000000000060003514156050578060005260206000f35b3660008037600080366000845af43d6000803e60008114156070573d6000fd5b3d6000f3fea264697066735822122003d1488ee65e08fa41e58e888a9865554c535f2c77126a82cb4c0f917f31441364736f6c63430007060033496e76616c69642073696e676c65746f6e20616464726573732070726f7669646564"
	safeTxTypehash          = "0xbb8310d486368db6bd6f849402fdd73ad53d316b5a4b2644ad6efe0f941286d8"
	domainSeparatorTypehash = "0x47e79534a245952e8b16893a336b85a3d9ea9fa8c573f3d803afb92a79469218"
	guardStorageSlot        = "0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8"
)

type Asset struct {
	Address  string
	Id       string
	Symbol   string
	Name     string
	Decimals uint32
	Chain    byte
}

type Transfer struct {
	Hash         string
	Index        int64
	TokenAddress string
	AssetId      string
	Sender       string
	Receiver     string
	Value        *big.Int
}

func GenerateAssetId(chain byte, assetKey string) string {
	if assetKey == EthereumEmptyAddress {
		panic(chain)
	}
	assetKey = strings.ToLower(assetKey)
	err := VerifyAssetKey(assetKey)
	if err != nil {
		panic(assetKey)
	}

	base := GetMixinChainID(int64(chain))
	return BuildChainAssetId(base, assetKey)
}

func VerifyAssetKey(assetKey string) error {
	if len(assetKey) != 42 {
		return fmt.Errorf("invalid mvm asset key %s", assetKey)
	}
	if !strings.HasPrefix(assetKey, "0x") {
		return fmt.Errorf("invalid mvm asset key %s", assetKey)
	}
	if assetKey != strings.ToLower(assetKey) {
		return fmt.Errorf("invalid mvm asset key %s", assetKey)
	}
	k, err := hex.DecodeString(assetKey[2:])
	if err != nil {
		return fmt.Errorf("invalid mvm asset key %s %s", assetKey, err.Error())
	}
	if len(k) != 20 {
		return fmt.Errorf("invalid mvm asset key %s", assetKey)
	}
	return nil
}

func BuildChainAssetId(base, asset string) string {
	h := md5.New()
	_, _ = io.WriteString(h, base)
	_, _ = io.WriteString(h, asset)
	sum := h.Sum(nil)
	sum[6] = (sum[6] & 0x0f) | 0x30
	sum[8] = (sum[8] & 0x3f) | 0x80
	id, err := uuid.FromBytes(sum)
	if err != nil {
		panic(hex.EncodeToString(sum))
	}
	return id.String()
}

// GetAccountApprovalHash preserves the proposal address casing. The result is
// the 32-byte message signed with the Ethereum signed message prefix.
func GetAccountApprovalHash(requestID, address string) []byte {
	return crypto.Keccak256([]byte("APPROVE:" + requestID + ":" + address))
}

func HashMessageForSignature(msg string) []byte {
	b, err := hex.DecodeString(msg)
	if err != nil {
		panic(msg)
	}
	hash := crypto.Keccak256Hash(fmt.Appendf(nil, "\x19Ethereum Signed Message:\n%d%s", len(b), b))
	return hash.Bytes()
}

// for each safe, when it signs a recovery to a destination, that
// signature should not be reused, so we use the address and destination
// together to bind the id, hence the request hash
func GetRecoveryRequestId(address, destination string) string {
	requestID := util.UniqueId("ETHEREUM:RECOVERY", address)
	return util.UniqueId(requestID, destination)
}

// TODO cross-chain deposits might be lost, which are sent from empty address
// and not included in the block traces in polygon pos
//
// 1. in trace, which has empty from
// 0x63df753b9987cd9bf12bb01c3e5c6ce5a0da923a3929639f8a6d149261a47633
// 0xe894fbb965aad350055c0516aa8f959f359c3685f588c8c9d78c80830dc23a5c
// 0x7df50728f6861af7ae6558207ae0b8f04b35e548ef8053c95fb7c936a70f16b1
//
// 2. not in trace, empty from, cross-chain deposit
// 0xa6ffb450b2d0cc6e51b5eefe2025f619d953d36531298235684b273572453c37
func LoopBlockTraces(chain byte, chainId string, traces []*RPCBlockCallTrace, block *RPCBlockWithTransactions) []*Transfer {
	if len(block.Tx) < len(traces) {
		panic(fmt.Errorf("%d %d %d %d", chain, block.Height, len(block.Tx), len(traces)))
	}
	if len(block.Tx) > len(traces) {
		switch chain {
		case ChainPolygon:
		default:
			panic(fmt.Errorf("%d %d %d %d", chain, block.Height, len(block.Tx), len(traces)))
		}
	}

	var transfers []*Transfer
	for i, t := range traces {
		hash := block.Tx[i].Hash
		txTransfers, _ := LoopCalls(chain, chainId, hash, t.Result, 0)
		transfers = append(transfers, txTransfers...)
	}
	return transfers
}

func LoopCalls(chain byte, chainId, hash string, trace *RPCTransactionCallTrace, index int64) ([]*Transfer, int64) {
	var transfers []*Transfer
	switch {
	case trace.Error != "" || trace.Type == "STATICCALL":
		return transfers, index + 1
	case trace.Type == "DELEGATECALL" || trace.Type == "CALLCODE":
	// DELEGATECALL and CALLCODE frames report the value inherited
	// from their parent call frame, but no ether moves between
	// accounts for these frames themselves. Their children are
	// still real calls and must be visited below.
	case trace.Value != "": // ETH transfer
		value, _ := new(big.Int).SetString(trace.Value[2:], 16)
		to := common.HexToAddress(trace.To)
		sender := common.HexToAddress(trace.From)
		if value.Cmp(big.NewInt(0)) > 0 {
			transfers = append(transfers, &Transfer{
				Hash:         hash,
				Index:        index,
				Value:        value,
				Receiver:     to.Hex(),
				TokenAddress: EthereumEmptyAddress,
				AssetId:      chainId,
				Sender:       sender.Hex(),
			})
		}
	}

	index = index + 1
	for _, c := range trace.Calls {
		ts, end := LoopCalls(chain, chainId, hash, c, index)
		index = end
		transfers = append(transfers, ts...)
	}
	return transfers, index
}

func VerifyDeposit(ctx context.Context, chain byte, rpc, hash, chainId, assetAddress, destination string, precision int32, index int64, amount *big.Int) (*Transfer, *RPCTransaction, error) {
	etx, err := RPCGetTransactionByHash(ctx, rpc, hash)
	logger.Printf("ethereum.RPCGetTransactionByHash(%s) => %v %v", hash, etx, err)
	if err != nil {
		return nil, nil, fmt.Errorf("malicious ethereum deposit or node not in sync? %s: %w", hash, err)
	}
	if etx == nil {
		return nil, nil, fmt.Errorf("missing ethereum deposit transaction %s", hash)
	}
	traces, err := RPCDebugTraceTransactionByHash(ctx, rpc, hash)
	logger.Printf("ethereum.RPCDebugTraceTransactionByHash(%s) => %v", hash, err)
	if err != nil {
		return nil, nil, err
	}
	transfers, _ := LoopCalls(chain, chainId, hash, traces, 0)
	logger.Printf("number of coin transfers: %#v %d", traces, len(transfers))
	erc20Transfers, err := GetERC20TransferLogFromBlock(ctx, rpc, int64(chain), int64(etx.BlockHeight))
	logger.Printf("ethereum.GetERC20TransferLogFromBlock(%d) => %v", etx.BlockHeight, err)
	if err != nil {
		return nil, nil, err
	}
	transfers = append(transfers, erc20Transfers...)
	for i, t := range transfers {
		logger.Verbosef("transfer %d: %v", i, t)
		match, err := matchDepositTransferAndBalanceChange(ctx, rpc, etx.BlockHeight, t, hash, assetAddress, destination, index, amount, precision)
		if err != nil || match {
			return t, etx, err
		}
	}
	return nil, nil, nil
}

// matchDepositTransferAndBalanceChange reports whether the transfer is
// the claimed deposit and the receiver's balance in the deposit block
// increased by exactly the transferred amount. The balance cross-check
// rejects fabricated trace transfers, because no real balance change
// backs them. The comparison uses the raw on-chain transfer value, not
// the precision-normalized deposit amount, because the balance delta
// includes the sub-precision dust that Mixin amount rounding discards.
//
// The strict equality intentionally returns an error on mismatch, but
// it cannot distinguish a fabricated transfer from a real deposit to an
// address whose balance moves for other reasons in the same block, so
// it also errors on legitimate deposits in these rare scenarios:
//
//   - two or more deposits to the same receiver and asset in one block,
//     because the balance delta is their sum, not the claimed amount;
//   - a deposit to an address that spends the same asset in the same
//     block, e.g. a withdrawal from the safe in the same block, or a
//     contract that forwards the funds in the very same transaction;
//   - fee-on-transfer or rebasing tokens, where the logged transfer
//     amount differs from the actual balance delta.
//
// Both VerifyDeposit callers (the observer deposit confirmation loop
// and the keeper deposit verification) escalate this error to a panic,
// halting deposit processing until manual intervention, rather than
// crediting a possibly fabricated deposit.
func matchDepositTransferAndBalanceChange(ctx context.Context, rpc string, blockHeight uint64, t *Transfer, hash, assetAddress, destination string, index int64, amount *big.Int, precision int32) (bool, error) {
	if !matchDepositTransfer(t, hash, assetAddress, destination, index, amount, precision) {
		return false, nil
	}
	balancePrev, err := RPCGetAssetBalanceAtBlock(ctx, rpc, t.Receiver, t.TokenAddress, blockHeight-1)
	if err != nil {
		return false, err
	}
	balanceNow, err := RPCGetAssetBalanceAtBlock(ctx, rpc, t.Receiver, t.TokenAddress, blockHeight)
	if err != nil {
		return false, err
	}
	balanceAfterDeposit := new(big.Int).Add(balancePrev, t.Value)
	if balanceNow.Cmp(balanceAfterDeposit) == 0 {
		return true, nil
	}
	return false, fmt.Errorf("ethereum.RPCGetAssetBalanceAtBlock(%s, %d, %s, %s) => %s %s inconsistent",
		rpc, blockHeight, t.Receiver, t.TokenAddress, balancePrev, balanceNow)
}

// matchDepositTransfer reports whether the transfer is the claimed
// deposit. The ERC20 transfers are collected from the entire block of
// the claimed transaction, so a transfer must be bound to the claimed
// transaction hash, otherwise the same transfer could be credited
// multiple times under different transaction hashes of the block.
func matchDepositTransfer(t *Transfer, hash, assetAddress, destination string, index int64, amount *big.Int, precision int32) bool {
	if !strings.EqualFold(t.Hash, hash) {
		return false
	}
	tv := NormalizeAmount(t.Value, precision)
	return t.TokenAddress == assetAddress && t.Index == index && t.Receiver == destination && amount.Cmp(tv) == 0
}

func CheckFinalization(num uint64, chain byte) bool {
	switch chain {
	case ChainEthereum:
		return num >= 1
	case ChainPolygon:
		return num >= 256
	case chainMVM:
		return num >= 1
	default:
		panic(chain)
	}
}

func ParseAmount(amount string, decimals int32) *big.Int {
	amt := decimal.RequireFromString(amount)
	amt = amt.Mul(decimal.New(1, decimals))
	if !amt.IsInteger() {
		panic(amount)
	}
	return amt.BigInt()
}

func UnitAmount(amount *big.Int, decimals int32) string {
	amt := decimal.NewFromBigInt(amount, -decimals)
	return amt.String()
}

func GetEvmChainID(chain int64) int64 {
	switch chain {
	case ChainEthereum:
		return 1
	case ChainPolygon:
		return 137
	case chainMVM:
		return 73927
	default:
		panic(chain)
	}
}

func GetMixinChainID(chain int64) string {
	switch chain {
	case ChainEthereum:
		return "43d61dcd-e413-450d-80b8-101d5e903357"
	case ChainPolygon:
		return "b7938396-3f94-4e0a-9179-d3440718156f"
	case chainMVM:
		return "a0ffd769-5850-4b48-9651-d2ae44a3e64d"
	default:
		panic(chain)
	}
}

// FIXME fetch with the block number
func FetchAsset(ctx context.Context, chain byte, rpc, address string) (*Asset, error) {
	addr := common.HexToAddress(address)
	assetId := GenerateAssetId(chain, strings.ToLower(address))

	conn, err := ethclient.DialContext(ctx, rpc)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	token, err := abi.NewAsset(addr, conn)
	if err != nil {
		return nil, err
	}
	opts := &bind.CallOpts{Context: ctx}
	name, err := token.Name(opts)
	if err != nil {
		return nil, err
	}
	symbol, err := token.Symbol(opts)
	if err != nil {
		return nil, err
	}
	decimals, err := token.Decimals(opts)
	if err != nil {
		return nil, err
	}

	return &Asset{
		Address:  address,
		Id:       assetId,
		Name:     name,
		Symbol:   symbol,
		Decimals: uint32(decimals),
		Chain:    chain,
	}, nil
}

func NormalizeAmount(b *big.Int, precision int32) *big.Int {
	return decimal.NewFromBigInt(b, -precision).RoundFloor(8).Mul(decimal.New(1, precision)).BigInt()
}

func NormalizeAddress(addr string) string {
	if len(addr) != 42 {
		panic(addr)
	}
	norm := common.HexToAddress(addr).Hex()
	if !strings.EqualFold(norm, addr) {
		panic(addr)
	}
	return norm
}

func PrivToAddress(priv string) (*common.Address, error) {
	privateKey, err := crypto.HexToECDSA(priv)
	if err != nil {
		return nil, err
	}

	publicKey := privateKey.Public()
	publicKeyECDSA, _ := publicKey.(*ecdsa.PublicKey)

	addr := crypto.PubkeyToAddress(*publicKeyECDSA)
	return &addr, nil
}

func packSetupArguments(ownersAddrs []string, threshold int64, data []byte, to, fallbackHandler, paymentToken, paymentReceiver common.Address, payment *big.Int) []byte {
	safeAbi, err := ga.JSON(strings.NewReader(abi.GnosisSafeMetaData.ABI))
	if err != nil {
		panic(err)
	}

	var owners []common.Address
	for _, a := range ownersAddrs {
		owners = append(owners, common.HexToAddress(a))
	}

	args, err := safeAbi.Pack(
		"setup",
		owners,
		big.NewInt(threshold),
		to,
		data,
		fallbackHandler,
		paymentToken,
		payment,
		paymentReceiver,
	)
	if err != nil {
		panic(err)
	}
	return args
}

func packSafeArguments(address string) []byte {
	addressTy, err := ga.NewType("address", "", nil)
	if err != nil {
		panic(err)
	}

	arguments := ga.Arguments{
		{
			Type: addressTy,
		},
	}

	args, err := arguments.Pack(
		common.HexToAddress(address),
	)
	if err != nil {
		panic(err)
	}
	return args
}

func packSaltArguments(salt *big.Int) []byte {
	uint256Ty, err := ga.NewType("uint256", "", nil)
	if err != nil {
		panic(err)
	}

	arguments := ga.Arguments{
		{
			Type: uint256Ty,
		},
	}

	args, err := arguments.Pack(
		salt,
	)
	if err != nil {
		panic(err)
	}
	return args
}

func packSafeTransactionArguments(tx *SafeTransaction) []byte {
	bytes32Ty, err := ga.NewType("bytes32", "", nil)
	if err != nil {
		panic(err)
	}
	addressTy, err := ga.NewType("address", "", nil)
	if err != nil {
		panic(err)
	}
	uint256Ty, err := ga.NewType("uint256", "", nil)
	if err != nil {
		panic(err)
	}
	arguments := ga.Arguments{
		{
			Type: bytes32Ty,
		},
		{
			Type: addressTy,
		},
		{
			Type: uint256Ty,
		},
		{
			Type: bytes32Ty,
		},
		{
			Type: uint256Ty,
		},
		{
			Type: uint256Ty,
		},
		{
			Type: uint256Ty,
		},
		{
			Type: uint256Ty,
		},
		{
			Type: addressTy,
		},
		{
			Type: addressTy,
		},
		{
			Type: uint256Ty,
		},
	}

	bSafeTxTypehash, err := hex.DecodeString(safeTxTypehash[2:])
	if err != nil {
		panic(err)
	}
	args, err := arguments.Pack(
		toBytes32(bSafeTxTypehash),
		tx.Destination,
		tx.Value,
		toBytes32(crypto.Keccak256(tx.Data)),
		new(big.Int).SetInt64(int64(tx.Operation)),
		tx.SafeTxGas,
		tx.BaseGas,
		tx.GasPrice,
		tx.GasToken,
		tx.RefundReceiver,
		tx.Nonce,
	)
	if err != nil {
		panic(err)
	}
	return args
}

func packDomainSeparatorArguments(chainID int64, safeAddress string) []byte {
	bytes32Ty, err := ga.NewType("bytes32", "", nil)
	if err != nil {
		panic(err)
	}
	addressTy, err := ga.NewType("address", "", nil)
	if err != nil {
		panic(err)
	}
	uint256Ty, err := ga.NewType("uint256", "", nil)
	if err != nil {
		panic(err)
	}
	arguments := ga.Arguments{
		{
			Type: bytes32Ty,
		},
		{
			Type: uint256Ty,
		},
		{
			Type: addressTy,
		},
	}

	bDomainSeparatorTypehash, err := hex.DecodeString(domainSeparatorTypehash[2:])
	if err != nil {
		panic(err)
	}
	args, err := arguments.Pack(
		toBytes32(bDomainSeparatorTypehash),
		new(big.Int).SetInt64(chainID),
		common.HexToAddress(safeAddress),
	)
	if err != nil {
		panic(err)
	}
	return args
}

func SignerInit(ctx context.Context, conn *ethclient.Client, key string, evmChainId int64) (*bind.TransactOpts, error) {
	chainId := new(big.Int).SetInt64(evmChainId)
	priv, err := crypto.HexToECDSA(key)
	if err != nil {
		return nil, err
	}
	signer, err := bind.NewKeyedTransactorWithChainID(priv, chainId)
	if err != nil {
		return nil, err
	}

	signer.GasFeeCap, err = suggestMaxFeePerGas(ctx, conn)
	if err != nil {
		return nil, err
	}
	signer.GasTipCap, err = suggestMaxPriorityFeePerGas(ctx, conn)
	if err != nil {
		return nil, err
	}
	signer.Context = ctx
	return signer, nil
}

func suggestMaxFeePerGas(ctx context.Context, conn *ethclient.Client) (*big.Int, error) {
	gasPrice, err := conn.SuggestGasPrice(ctx)
	if err != nil {
		return nil, err
	}
	gasPrice = new(big.Int).Mul(gasPrice, big.NewInt(15))
	gasPrice = new(big.Int).Div(gasPrice, big.NewInt(10))
	return gasPrice, nil
}

func suggestMaxPriorityFeePerGas(ctx context.Context, conn *ethclient.Client) (*big.Int, error) {
	gasPrice, err := conn.SuggestGasTipCap(ctx)
	if err != nil {
		return nil, err
	}
	gasPrice = new(big.Int).Mul(gasPrice, big.NewInt(15))
	gasPrice = new(big.Int).Div(gasPrice, big.NewInt(10))
	return gasPrice, nil
}

func safeInit(ctx context.Context, chainId int64, rpc, address string) (*ethclient.Client, *abi.GnosisSafe, error) {
	conn, err := ethclient.DialContext(ctx, rpc)
	if err != nil {
		return nil, nil, err
	}
	id, err := conn.ChainID(ctx)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if id.Cmp(big.NewInt(chainId)) != 0 {
		conn.Close()
		return nil, nil, fmt.Errorf("safeInit(%d, %s) => %s", chainId, rpc, id)
	}

	abi, err := abi.NewGnosisSafe(common.HexToAddress(address), conn)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}

	return conn, abi, nil
}

func factoryInit(ctx context.Context, rpc string) (*ethclient.Client, *abi.ProxyFactory, error) {
	conn, err := ethclient.DialContext(ctx, rpc)
	if err != nil {
		return nil, nil, err
	}

	abi, err := abi.NewProxyFactory(common.HexToAddress(EthereumSafeProxyFactoryAddress), conn)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}

	return conn, abi, nil
}

func guardInit(ctx context.Context, rpc string, guard string) (*ethclient.Client, *abi.MixinSafeGuard, error) {
	conn, err := ethclient.DialContext(ctx, rpc)
	if err != nil {
		return nil, nil, err
	}

	abi, err := abi.NewMixinSafeGuard(common.HexToAddress(guard), conn)
	if err != nil {
		conn.Close()
		return nil, nil, err
	}

	return conn, abi, nil
}

func toBytes32(b []byte) [32]byte {
	var b32 [32]byte
	copy(b32[:], b[:32])
	return b32
}
