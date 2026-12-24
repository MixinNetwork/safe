package ethereum

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"math"
	"math/big"
	"strings"

	mc "github.com/MixinNetwork/mixin/common"
	"github.com/MixinNetwork/safe/apps/bitcoin"
	"github.com/MixinNetwork/safe/apps/ethereum/abi"
	ga "github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
	"golang.org/x/crypto/sha3"
)

// gnosis safe
// https://github.com/safe-global/safe-core-sdk/blob/main/guides/integrating-the-safe-core-sdk.md
// execTransaction(address to, uint256 value, bytes data, uint8 operation, uint256 safeTxGas, uint256 baseGas, uint256 gasPrice, address gasToken, address refundReceiver, bytes signatures)

const (
	functionERC20Transfer = "a9059cbb"
	functionMultiSend     = "8d80ff0a"
)

type SafeTransaction struct {
	RequestHash    string
	ChainID        int64
	SafeAddress    string
	Destination    common.Address
	Value          *big.Int
	Data           []byte
	Operation      uint8
	SafeTxGas      *big.Int
	BaseGas        *big.Int
	GasPrice       *big.Int
	GasToken       common.Address
	RefundReceiver common.Address
	Nonce          *big.Int
	Message        []byte
	Signatures     [][]byte
}

type Output struct {
	TokenAddress string
	Destination  string
	Amount       *big.Int
}

func CreateTransactionFromOutputs(ctx context.Context, typ int, chainId int64, id, safeAddress string, outputs []*Output, nonce *big.Int) (*SafeTransaction, error) {
	switch {
	case len(outputs) > 1 && typ == TypeMultiSendTx:
		return CreateMultiSendTransaction(ctx, chainId, id, safeAddress, outputs, nonce)
	case len(outputs) == 1:
		o := outputs[0]
		if o == nil || o.Amount == nil {
			return nil, fmt.Errorf("invalid ethereum transaction output amount")
		}
		return CreateTransaction(ctx, typ, chainId, id, safeAddress, o.Destination, o.TokenAddress, o.Amount.String(), nonce)
	default:
		return nil, fmt.Errorf("invalid outputs to create safe transaction")
	}
}

func CreateTransaction(ctx context.Context, typ int, chainID int64, id, safeAddress, destination, tokenAddress, amount string, nonce *big.Int) (*SafeTransaction, error) {
	if chainID <= 0 || !common.IsHexAddress(safeAddress) || !common.IsHexAddress(destination) || !common.IsHexAddress(tokenAddress) {
		return nil, fmt.Errorf("invalid ethereum transaction chain or address")
	}
	if nonce == nil || nonce.Sign() < 0 || nonce.BitLen() > 256 || tokenAddress == "" {
		return nil, fmt.Errorf("invalid ethereum transaction nonce or token address %s %s", nonce, tokenAddress)
	}
	value, ok := new(big.Int).SetString(amount, 10)
	if !ok || value.Sign() <= 0 || value.BitLen() > 256 {
		return nil, fmt.Errorf("invalid ethereum amount %s", amount)
	}
	tx := &SafeTransaction{
		ChainID:        chainID,
		SafeAddress:    safeAddress,
		Destination:    common.HexToAddress(destination),
		Value:          value,
		Operation:      operationTypeCall,
		SafeTxGas:      big.NewInt(0),
		BaseGas:        big.NewInt(0),
		GasPrice:       big.NewInt(0),
		GasToken:       common.HexToAddress(EthereumEmptyAddress),
		RefundReceiver: common.HexToAddress(EthereumEmptyAddress),
		Nonce:          nonce,
		Signatures:     make([][]byte, 3),
	}
	switch typ {
	case TypeETHTx:
	case TypeERC20Tx:
		norm := common.HexToAddress(tokenAddress).Hex()
		if norm == EthereumEmptyAddress {
			return nil, fmt.Errorf("invalid ERC20 address %s for TypeERC20Tx", tokenAddress)
		}
		tx.Destination = common.HexToAddress(norm)
		tx.Value = big.NewInt(0)
		tx.Data = buildERC20TxData(destination, value)
	default:
		return nil, fmt.Errorf("invalid safe transaction type: %d", typ)
	}
	tx.Message = tx.GetTransactionHash()
	tx.RequestHash = tx.GetRequestHash(id)
	return tx, nil
}

func CreateMultiSendTransaction(ctx context.Context, chainID int64, id, safeAddress string, outputs []*Output, nonce *big.Int) (*SafeTransaction, error) {
	if chainID <= 0 || !common.IsHexAddress(safeAddress) {
		return nil, fmt.Errorf("invalid ethereum transaction chain or safe address")
	}
	if nonce == nil || nonce.Sign() < 0 || nonce.BitLen() > 256 {
		return nil, fmt.Errorf("invalid ethereum transaction nonce")
	}
	if len(outputs) == 0 {
		return nil, fmt.Errorf("missing ethereum transaction outputs")
	}
	for _, output := range outputs {
		if output == nil || output.Amount == nil || output.Amount.Sign() <= 0 || output.Amount.BitLen() > 256 {
			return nil, fmt.Errorf("invalid ethereum transaction output amount")
		}
		if !common.IsHexAddress(output.Destination) || !common.IsHexAddress(output.TokenAddress) {
			return nil, fmt.Errorf("invalid ethereum transaction output address")
		}
	}
	tx := &SafeTransaction{
		ChainID:        chainID,
		SafeAddress:    safeAddress,
		Destination:    common.HexToAddress(EthereumMultiSendAddress),
		Value:          big.NewInt(0),
		Data:           buildMultiSendData(outputs),
		Operation:      operationTypeDelegateCall,
		SafeTxGas:      big.NewInt(0),
		BaseGas:        big.NewInt(0),
		GasPrice:       big.NewInt(0),
		GasToken:       common.HexToAddress(EthereumEmptyAddress),
		RefundReceiver: common.HexToAddress(EthereumEmptyAddress),
		Nonce:          nonce,
		Signatures:     make([][]byte, 3),
	}
	tx.Message = tx.GetTransactionHash()
	tx.RequestHash = tx.GetRequestHash(id)
	return tx, nil
}

func CreateEnableGuardTransaction(ctx context.Context, chainID int64, id, safeAddress, observerAddress string, timelock *big.Int) (*SafeTransaction, error) {
	if chainID <= 0 || !common.IsHexAddress(safeAddress) || !common.IsHexAddress(observerAddress) {
		return nil, fmt.Errorf("invalid ethereum guard chain or address")
	}
	if timelock == nil || timelock.Sign() <= 0 || timelock.BitLen() > 256 {
		return nil, fmt.Errorf("invalid timelock: %d", timelock)
	}
	zero := big.NewInt(0)
	tx := &SafeTransaction{
		ChainID:        chainID,
		SafeAddress:    safeAddress,
		Destination:    common.HexToAddress(EthereumMultiSendAddress),
		Value:          zero,
		Operation:      operationTypeDelegateCall,
		SafeTxGas:      zero,
		BaseGas:        zero,
		GasPrice:       zero,
		GasToken:       common.HexToAddress(EthereumEmptyAddress),
		RefundReceiver: common.HexToAddress(EthereumEmptyAddress),
		Nonce:          zero,
		Signatures:     make([][]byte, 3),
	}
	tx.Data = tx.buildEnableGuardData(observerAddress, timelock)
	tx.Message = tx.GetTransactionHash()
	tx.RequestHash = tx.GetRequestHash(id)
	return tx, nil
}

// this hash is not signed on ethereum, the signers only sign message
// it is for the keeper to distinguish different requests of an
// identical transaction, i.e. a user may cancel a transaction and
// start an identical one, then it is seen as two requests
func (tx *SafeTransaction) GetRequestHash(id string) string {
	msg := tx.GetTransactionHash()
	if !bytes.Equal(msg, tx.Message) {
		panic(id)
	}
	hash := crypto.Keccak256(append([]byte(id), tx.Message...))
	return hex.EncodeToString(hash)
}

func (tx *SafeTransaction) Marshal() []byte {
	enc := mc.NewEncoder()
	enc.WriteUint64(uint64(tx.ChainID))
	enc.WriteUint64(uint64(tx.Operation))
	bitcoin.WriteBytes(enc, []byte(tx.RequestHash))
	bitcoin.WriteBytes(enc, []byte(tx.SafeAddress))
	bitcoin.WriteBytes(enc, tx.Destination.Bytes())
	bitcoin.WriteBytes(enc, tx.Value.Bytes())
	bitcoin.WriteBytes(enc, tx.Data)
	bitcoin.WriteBytes(enc, tx.Nonce.Bytes())
	bitcoin.WriteBytes(enc, tx.Message)

	var signatures []string
	for _, sig := range tx.Signatures {
		signatures = append(signatures, hex.EncodeToString(sig))
	}
	sigs := strings.Join(signatures, ",")
	bitcoin.WriteBytes(enc, []byte(sigs))
	return enc.Bytes()
}

func UnmarshalSafeTransaction(b []byte) (*SafeTransaction, error) {
	dec := mc.NewDecoder(b)
	chainID, err := dec.ReadUint64()
	if err != nil {
		return nil, err
	}
	operation, err := dec.ReadUint64()
	if err != nil {
		return nil, err
	}
	if chainID > math.MaxInt64 {
		return nil, fmt.Errorf("invalid safe transaction chain id: %d", chainID)
	}
	if operation > math.MaxUint8 {
		return nil, fmt.Errorf("invalid safe transaction operation: %d", operation)
	}
	hash, err := dec.ReadBytes()
	if err != nil {
		return nil, err
	}
	safeAddress, err := dec.ReadBytes()
	if err != nil {
		return nil, err
	}
	destination, err := dec.ReadBytes()
	if err != nil {
		return nil, err
	}
	if len(destination) != common.AddressLength {
		return nil, fmt.Errorf("invalid safe transaction destination length: %d", len(destination))
	}
	valueByte, err := dec.ReadBytes()
	if err != nil {
		return nil, err
	}
	if len(valueByte) > 32 {
		return nil, fmt.Errorf("safe transaction value exceeds uint256")
	}
	data, err := dec.ReadBytes()
	if err != nil {
		return nil, err
	}
	nonce, err := dec.ReadBytes()
	if err != nil {
		return nil, err
	}
	if len(nonce) > 32 {
		return nil, fmt.Errorf("safe transaction nonce exceeds uint256")
	}
	msg, err := dec.ReadBytes()
	if err != nil {
		return nil, err
	}
	signature, err := dec.ReadBytes()
	if err != nil {
		return nil, err
	}
	// the empty signature is ",,"
	sigsStr := strings.Split(string(signature), ",")
	if len(sigsStr) != 3 {
		return nil, fmt.Errorf("invalid safe transaction signature count: %d", len(sigsStr))
	}

	signatures := make([][]byte, 3)
	for i, s := range sigsStr {
		if s == "" {
			continue
		}
		sig, err := hex.DecodeString(s)
		if err != nil {
			return nil, err
		}
		if len(sig) != 65 {
			return nil, fmt.Errorf("invalid safe transaction signature length: %d", len(sig))
		}
		signatures[i] = sig
	}

	return &SafeTransaction{
		RequestHash:    string(hash),
		ChainID:        int64(chainID),
		SafeAddress:    string(safeAddress),
		Destination:    common.BytesToAddress(destination),
		Value:          new(big.Int).SetBytes(valueByte),
		Data:           data,
		Operation:      uint8(operation),
		SafeTxGas:      new(big.Int).SetInt64(0),
		BaseGas:        new(big.Int).SetInt64(0),
		GasPrice:       new(big.Int).SetInt64(0),
		GasToken:       common.HexToAddress(EthereumEmptyAddress),
		RefundReceiver: common.HexToAddress(EthereumEmptyAddress),
		Nonce:          new(big.Int).SetBytes(nonce),
		Message:        msg,
		Signatures:     signatures,
	}, nil
}

func (tx *SafeTransaction) ValidTransaction(ctx context.Context, rpc string) error {
	conn, abi, err := safeInit(ctx, tx.ChainID, rpc, tx.SafeAddress)
	if err != nil {
		return err
	}
	defer conn.Close()

	var signature []byte
	count := 0
	for _, sig := range tx.Signatures {
		if sig == nil {
			continue
		}
		signature = append(signature, sig...)
		count += 1
	}
	if count < 2 {
		return fmt.Errorf("SafeTransaction has insufficient signatures")
	}

	success, err := abi.ValidTransaction(
		&bind.CallOpts{Context: ctx},
		tx.Destination,
		tx.Value,
		tx.Data,
		tx.Operation,
		tx.SafeTxGas,
		tx.BaseGas,
		tx.GasPrice,
		tx.GasToken,
		tx.RefundReceiver,
		signature,
	)
	if err != nil {
		return fmt.Errorf("ValidTransaction(%s) => %t: %w", tx.RequestHash, success, err)
	}
	if !success {
		return fmt.Errorf("ValidTransaction(%s) => false", tx.RequestHash)
	}
	return nil
}

func (tx *SafeTransaction) BuildTransaction(ctx context.Context, rpc, key string) (*types.Transaction, error) {
	conn, safeAbi, err := safeInit(ctx, tx.ChainID, rpc, tx.SafeAddress)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	signer, err := SignerInit(ctx, conn, key, tx.ChainID)
	if err != nil {
		return nil, err
	}

	var signature []byte
	count := 0
	for _, sig := range tx.Signatures {
		if sig == nil {
			continue
		}
		signature = append(signature, sig...)
		count += 1
	}
	if count < 2 {
		return nil, fmt.Errorf("SafeTransaction has insufficient signatures")
	}

	signer.NoSend = true
	t, err := safeAbi.ExecTransaction(
		signer,
		tx.Destination,
		tx.Value,
		tx.Data,
		tx.Operation,
		tx.SafeTxGas,
		tx.BaseGas,
		tx.GasPrice,
		tx.GasToken,
		tx.RefundReceiver,
		signature,
	)
	if err != nil {
		return nil, err
	}
	return t, nil
}

// WaitMinedSuccess waits until the transaction is mined and requires it
// to have executed successfully. bind.WaitMined alone does not fail for
// reverted transactions, and treating a reverted transaction as a success
// corrupts the accounting of the safe balances.
func WaitMinedSuccess(ctx context.Context, conn *ethclient.Client, t *types.Transaction) (*types.Receipt, error) {
	receipt, err := bind.WaitMined(ctx, conn, t)
	if err != nil {
		return nil, err
	}
	if receipt.Status != types.ReceiptStatusSuccessful {
		return receipt, fmt.Errorf("transaction %s reverted", t.Hash().Hex())
	}
	return receipt, nil
}

func SendAndWaitMined(ctx context.Context, rpc string, t *types.Transaction) error {
	_, err := SendAndWaitMinedWithReceipt(ctx, rpc, t)
	return err
}

func SendAndWaitMinedWithReceipt(ctx context.Context, rpc string, t *types.Transaction) (*types.Receipt, error) {
	conn, err := ethclient.DialContext(ctx, rpc)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	err = conn.SendTransaction(ctx, t)
	if err != nil {
		return nil, err
	}
	return WaitMinedSuccess(ctx, conn, t)
}

func (tx *SafeTransaction) ExtractOutputs() ([]*Output, error) {
	if tx == nil || tx.Value == nil {
		return nil, fmt.Errorf("invalid nil safe transaction value")
	}
	switch tx.Operation {
	case operationTypeDelegateCall:
		return tx.parseMultiSendData()
	case operationTypeCall:
	default:
		return nil, fmt.Errorf("invalid safe transaction operation: %d", tx.Operation)
	}

	if tx.Destination == (common.Address{}) {
		return nil, fmt.Errorf("invalid safe transaction destination")
	}
	if len(tx.Data) == 0 {
		if tx.Value.Sign() <= 0 {
			return nil, fmt.Errorf("invalid native transfer amount: %s", tx.Value)
		}
		return []*Output{{
			TokenAddress: EthereumEmptyAddress,
			Destination:  tx.Destination.Hex(),
			Amount:       new(big.Int).Set(tx.Value),
		}}, nil
	}
	if tx.Value.Sign() != 0 {
		return nil, fmt.Errorf("invalid ERC20 transaction value: %s", tx.Value)
	}
	return parseERC20Output(tx.Destination, tx.Data)
}

func parseERC20Output(token common.Address, data []byte) ([]*Output, error) {
	if token == (common.Address{}) {
		return nil, fmt.Errorf("invalid ERC20 token address")
	}
	if len(data) != 68 || hex.EncodeToString(data[:4]) != functionERC20Transfer {
		return nil, fmt.Errorf("invalid ERC20 transfer data: %d", len(data))
	}
	if !bytes.Equal(data[4:16], make([]byte, 12)) {
		return nil, fmt.Errorf("non-canonical ERC20 transfer destination")
	}
	destination := common.BytesToAddress(data[16:36])
	if destination == (common.Address{}) {
		return nil, fmt.Errorf("invalid ERC20 transfer destination")
	}
	amount := new(big.Int).SetBytes(data[36:68])
	if amount.Sign() <= 0 {
		return nil, fmt.Errorf("invalid ERC20 transfer amount: %s", amount)
	}
	return []*Output{{
		TokenAddress: token.Hex(),
		Destination:  destination.Hex(),
		Amount:       amount,
	}}, nil
}

func (tx *SafeTransaction) GetTransactionHash() []byte {
	safeTxHash := crypto.Keccak256(packSafeTransactionArguments(tx))
	domain := packDomainSeparatorArguments(tx.ChainID, tx.SafeAddress)
	domainSeparator := crypto.Keccak256(domain)
	var txData []byte
	txData = append(txData, []byte{0x19, 0x01}...)
	txData = append(txData, domainSeparator...)
	txData = append(txData, safeTxHash...)
	hash := crypto.Keccak256(txData)
	return hash
}

func (tx *SafeTransaction) parseMultiSendData() ([]*Output, error) {
	if tx.Operation != operationTypeDelegateCall {
		return nil, fmt.Errorf("invalid MultiSend operation: %d", tx.Operation)
	}
	if tx.Destination != common.HexToAddress(EthereumMultiSendAddress) {
		return nil, fmt.Errorf("invalid MultiSend destination: %s", tx.Destination.Hex())
	}
	if tx.Value == nil || tx.Value.Sign() != 0 {
		return nil, fmt.Errorf("invalid MultiSend value: %v", tx.Value)
	}
	multiSendData, err := unpackMultiSendData(tx.Data)
	if err != nil {
		return nil, err
	}

	var outputs []*Output
	for offset := 0; offset < len(multiSendData); {
		const headerLength = 1 + common.AddressLength + 32 + 32
		if len(multiSendData)-offset < headerLength {
			return nil, fmt.Errorf("truncated MultiSend entry at %d", offset)
		}
		operation := multiSendData[offset]
		offset++
		if operation != operationTypeCall {
			return nil, fmt.Errorf("invalid MultiSend inner operation at %d: %d", offset-1, operation)
		}

		to := common.BytesToAddress(multiSendData[offset : offset+common.AddressLength])
		offset += common.AddressLength
		if to == (common.Address{}) {
			return nil, fmt.Errorf("invalid MultiSend inner destination")
		}
		amount := new(big.Int).SetBytes(multiSendData[offset : offset+32])
		offset += 32
		dataLengthWord := multiSendData[offset : offset+32]
		offset += 32
		dataLength, err := boundedABIUint(dataLengthWord, len(multiSendData)-offset)
		if err != nil {
			return nil, fmt.Errorf("invalid MultiSend inner data length: %w", err)
		}
		data := multiSendData[offset : offset+dataLength]
		offset += dataLength

		switch dataLength {
		case 0:
			if amount.Sign() <= 0 {
				return nil, fmt.Errorf("invalid MultiSend native amount: %s", amount)
			}
			outputs = append(outputs, &Output{
				TokenAddress: EthereumEmptyAddress,
				Destination:  to.Hex(),
				Amount:       amount,
			})
		case 68:
			if amount.Sign() != 0 {
				return nil, fmt.Errorf("invalid MultiSend ERC20 value: %s", amount)
			}
			tokenOutputs, err := parseERC20Output(to, data)
			if err != nil {
				return nil, err
			}
			outputs = append(outputs, tokenOutputs[0])
		default:
			return nil, fmt.Errorf("invalid MultiSend inner data size: %d", dataLength)
		}
	}
	if len(outputs) == 0 {
		return nil, fmt.Errorf("empty MultiSend transaction")
	}
	return outputs, nil
}

func unpackMultiSendData(data []byte) ([]byte, error) {
	if len(data) < 68 {
		return nil, fmt.Errorf("truncated MultiSend data: %d", len(data))
	}
	if hex.EncodeToString(data[:4]) != functionMultiSend {
		return nil, fmt.Errorf("invalid MultiSend selector: %x", data[:4])
	}
	if new(big.Int).SetBytes(data[4:36]).Cmp(big.NewInt(32)) != 0 {
		return nil, fmt.Errorf("invalid MultiSend ABI offset")
	}
	dataLength, err := boundedABIUint(data[36:68], len(data)-68)
	if err != nil {
		return nil, fmt.Errorf("invalid MultiSend ABI length: %w", err)
	}
	paddedLength := (dataLength + 31) / 32 * 32
	if paddedLength > len(data)-68 || len(data) != 68+paddedLength {
		return nil, fmt.Errorf("invalid MultiSend padded length: %d", len(data))
	}
	for _, padding := range data[68+dataLength:] {
		if padding != 0 {
			return nil, fmt.Errorf("invalid MultiSend ABI padding")
		}
	}
	return data[68 : 68+dataLength], nil
}

func boundedABIUint(word []byte, maximum int) (int, error) {
	if len(word) != 32 {
		return 0, fmt.Errorf("invalid ABI word length: %d", len(word))
	}
	value := new(big.Int).SetBytes(word)
	if !value.IsUint64() || value.Uint64() > uint64(maximum) {
		return 0, fmt.Errorf("ABI value out of bounds: %s", value)
	}
	return int(value.Uint64()), nil
}

func (tx *SafeTransaction) buildEnableGuardData(observer string, timelock *big.Int) []byte {
	safeAbi, err := ga.JSON(strings.NewReader(abi.GnosisSafeMetaData.ABI))
	if err != nil {
		panic(err)
	}
	args, err := safeAbi.Pack(
		"setGuard",
		common.HexToAddress(EthereumSafeGuardAddress),
	)
	if err != nil {
		panic(err)
	}
	setGuardData := buildMetaTxData(common.HexToAddress(tx.SafeAddress), big.NewInt(0), args)

	guardAbi, err := ga.JSON(strings.NewReader(abi.MixinSafeGuardMetaData.ABI))
	if err != nil {
		panic(err)
	}
	args, err = guardAbi.Pack(
		"guardSafe",
		common.HexToAddress(observer),
		timelock,
	)
	if err != nil {
		panic(err)
	}
	guardSafeData := buildMetaTxData(common.HexToAddress(EthereumSafeGuardAddress), big.NewInt(0), args)

	data := []byte{}
	data = append(data, setGuardData...)
	data = append(data, guardSafeData...)
	abi, err := ga.JSON(strings.NewReader(abi.MultiSendMetaData.ABI))
	if err != nil {
		panic(err)
	}
	args, err = abi.Pack(
		"multiSend",
		data,
	)
	if err != nil {
		panic(err)
	}
	return args
}

func buildERC20TxData(receiver string, amount *big.Int) []byte {
	if amount.Sign() <= 0 {
		panic(amount.String())
	}
	transferFnSignature := []byte("transfer(address,uint256)")
	hash := sha3.NewLegacyKeccak256()
	hash.Write(transferFnSignature)
	methodID := hash.Sum(nil)[:4]

	paddedAddress := common.LeftPadBytes(common.HexToAddress(receiver).Bytes(), 32)
	paddedAmount := common.LeftPadBytes(amount.Bytes(), 32)

	var data []byte
	data = append(data, methodID...)
	data = append(data, paddedAddress...)
	data = append(data, paddedAmount...)
	return data
}

func buildMultiSendData(outputs []*Output) []byte {
	metaTxsData := []byte{}
	for _, o := range outputs {
		if o.Amount.Sign() <= 0 {
			panic(o.Amount.String())
		}
		destination, amount, data := o.Destination, o.Amount, []byte{}
		tokenAddress := common.HexToAddress(o.TokenAddress).Hex()
		if tokenAddress != EthereumEmptyAddress {
			destination = tokenAddress
			amount = big.NewInt(0)
			data = buildERC20TxData(o.Destination, o.Amount)
		}
		data = buildMetaTxData(common.HexToAddress(destination), amount, data)
		metaTxsData = append(metaTxsData, data...)
	}

	abi, err := ga.JSON(strings.NewReader(abi.MultiSendMetaData.ABI))
	if err != nil {
		panic(err)
	}
	args, err := abi.Pack(
		"multiSend",
		metaTxsData,
	)
	if err != nil {
		panic(err)
	}
	return args
}

func buildMetaTxData(to common.Address, amount *big.Int, data []byte) []byte {
	if amount.Sign() < 0 {
		panic(amount.String())
	}
	dataLen := big.NewInt(int64(len(data)))

	var meta []byte
	meta = append(meta, byte(operationTypeCall))
	meta = append(meta, to.Bytes()...)
	meta = append(meta, common.LeftPadBytes(amount.Bytes(), 32)...)
	meta = append(meta, common.LeftPadBytes(dataLen.Bytes(), 32)...)
	meta = append(meta, data...)
	return meta
}

func ProcessSignature(signature []byte) []byte {
	// Golang returns the recovery ID in the last byte instead of v
	// v = 27 + rid
	signature[64] += 27
	// Sign with prefix
	signature[64] += 4
	return signature
}

func CheckTransactionPartiallySignedBy(raw, public string) bool {
	b, err := hex.DecodeString(raw)
	if err != nil {
		return false
	}
	st, err := UnmarshalSafeTransaction(b)
	if err != nil {
		return false
	}
	if !bytes.Equal(st.Message, st.GetTransactionHash()) {
		return false
	}

	for _, sig := range st.Signatures {
		if sig != nil {
			err := VerifyMessageSignature(public, st.Message, sig, true)
			if err == nil {
				return true
			}
		}
	}
	return false
}
