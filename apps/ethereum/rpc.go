package ethereum

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/MixinNetwork/mixin/logger"
	"github.com/MixinNetwork/safe/apps/ethereum/abi"
	"github.com/MixinNetwork/safe/util"
	"github.com/ethereum/go-ethereum"
	ga "github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"
)

type RPCBlock struct {
	Hash      string   `json:"hash"`
	Number    string   `json:"number"`
	Tx        []string `json:"transactions"`
	Timestamp string   `json:"timestamp"`

	Height uint64
	Time   time.Time
}

type RPCBlockWithTransactions struct {
	Hash       string            `json:"hash"`
	ParentHash string            `json:"parentHash"`
	Number     string            `json:"number"`
	Tx         []*RPCTransaction `json:"transactions"`

	Height uint64
}

type RPCTransaction struct {
	BlockHash        string `json:"blockHash"`
	BlockNumber      string `json:"blockNumber"`
	ChainID          string `json:"chainId"`
	From             string `json:"from"`
	Gas              string `json:"gas"`
	GasPrice         string `json:"gasPrice"`
	Hash             string `json:"hash"`
	Input            string `json:"input"`
	Nonce            string `json:"nonce"`
	To               string `json:"to"`
	TransactionIndex string `json:"transactionIndex"`
	Type             string `json:"type"`
	Value            string `json:"value"`

	BlockHeight uint64
}

type RPCBlockCallTrace struct {
	Result *RPCTransactionCallTrace `json:"result"`
}
type RPCTransactionCallTrace struct {
	Calls   []*RPCTransactionCallTrace `json:"calls"`
	Error   string                     `json:"error"`
	From    string                     `json:"from"`
	Gas     string                     `json:"gas"`
	GasUsed string                     `json:"gasUsed"`
	Input   string                     `json:"input"`
	Output  string                     `json:"output"`
	To      string                     `json:"to"`
	Type    string                     `json:"type"`
	Value   string                     `json:"value"`
}

func RPCGetBlock(ctx context.Context, rpc, hash string) (*RPCBlock, error) {
	res, err := callEthereumRPCUntilSufficient(ctx, rpc, "eth_getBlockByHash", []any{hash, false})
	if err != nil {
		return nil, err
	}
	var b *RPCBlock
	err = json.Unmarshal(res, &b)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return nil, ethereum.NotFound
	}
	if b.Hash != hash {
		return nil, fmt.Errorf("unexpected block hash %s, expected %s", b.Hash, hash)
	}
	blockHeight, err := ethereumNumberToUint64(b.Number)
	if err != nil {
		return nil, err
	}
	b.Height = blockHeight
	timestamp, err := ethereumNumberToUint64(b.Timestamp)
	if err != nil {
		return nil, err
	}
	if timestamp > math.MaxInt64 {
		return nil, fmt.Errorf("invalid block timestamp %s", b.Timestamp)
	}
	b.Time = time.Unix(int64(timestamp), 0)
	return b, nil
}

func RPCGetBlockHeight(ctx context.Context, rpc string) (int64, error) {
	res, err := callEthereumRPCUntilSufficient(ctx, rpc, "eth_blockNumber", []any{})
	if err != nil {
		return 0, err
	}
	var h string
	err = json.Unmarshal(res, &h)
	if err != nil {
		return 0, err
	}
	height, err := ethereumNumberToUint64(h)
	if err != nil {
		return 0, err
	}
	if height > math.MaxInt64 {
		return 0, fmt.Errorf("invalid block height %s", h)
	}
	return int64(height), nil
}

func RPCGetBlockByHeight(ctx context.Context, rpc string, height int64) (*RPCBlock, error) {
	if height < 0 {
		return nil, fmt.Errorf("invalid block height %d", height)
	}
	h := fmt.Sprintf("0x%x", height)
	res, err := callEthereumRPCUntilSufficient(ctx, rpc, "eth_getBlockByNumber", []any{h, false})
	if err != nil {
		return nil, err
	}
	var b *RPCBlock
	err = json.Unmarshal(res, &b)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return nil, ethereum.NotFound
	}
	b.Height, err = ethereumNumberToUint64(b.Number)
	if err != nil {
		return nil, err
	}
	if b.Height != uint64(height) {
		return nil, fmt.Errorf("unexpected block height %d, expected %d", b.Height, height)
	}

	timestamp, err := ethereumNumberToUint64(b.Timestamp)
	if err != nil {
		return nil, err
	}
	if timestamp > math.MaxInt64 {
		return nil, fmt.Errorf("invalid block timestamp %s", b.Timestamp)
	}
	b.Time = time.Unix(int64(timestamp), 0)
	return b, err
}

func RPCGetBlockWithTransactions(ctx context.Context, rpc string, height int64) (*RPCBlockWithTransactions, error) {
	if height < 0 {
		return nil, fmt.Errorf("invalid block height %d", height)
	}
	h := fmt.Sprintf("0x%x", height)
	res, err := callEthereumRPCUntilSufficient(ctx, rpc, "eth_getBlockByNumber", []any{h, true})
	if err != nil {
		return nil, err
	}
	var b *RPCBlockWithTransactions
	err = json.Unmarshal(res, &b)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return nil, ethereum.NotFound
	}
	blockHeight, err := ethereumNumberToUint64(b.Number)
	if err != nil {
		return nil, err
	}
	b.Height = blockHeight
	if b.Height != uint64(height) {
		return nil, fmt.Errorf("unexpected block height %d, expected %d", b.Height, height)
	}
	for _, tx := range b.Tx {
		if tx == nil {
			return nil, fmt.Errorf("missing transaction in block %d", height)
		}
		tx.BlockHash = b.Hash
	}
	return b, nil
}

func RPCGetGasPrice(ctx context.Context, rpc string) (*big.Int, error) {
	res, err := callEthereumRPCUntilSufficient(ctx, rpc, "eth_gasPrice", []any{})
	if err != nil {
		return nil, err
	}
	var p string
	err = json.Unmarshal(res, &p)
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(p, "0x") {
		return nil, fmt.Errorf("invalid hex %s", p)
	}
	value, success := new(big.Int).SetString(p, 0)
	if !success {
		return nil, fmt.Errorf("invalid hex %s", p)
	}
	return value, err
}

func RPCGetTransactionByHash(ctx context.Context, rpc, hash string) (*RPCTransaction, error) {
	res, err := callEthereumRPCUntilSufficient(ctx, rpc, "eth_getTransactionByHash", []any{hash})
	if err != nil {
		return nil, err
	}
	var b *RPCTransaction
	err = json.Unmarshal(res, &b)
	if err != nil {
		return nil, err
	}
	if b == nil {
		return nil, ethereum.NotFound
	}
	if b.Hash != hash {
		return nil, fmt.Errorf("unexpected transaction hash %s, expected %s", b.Hash, hash)
	}
	if b.BlockNumber != "" {
		blockHeight, err := ethereumNumberToUint64(b.BlockNumber)
		if err != nil {
			return nil, err
		}
		b.BlockHeight = blockHeight
	}
	return b, nil
}

func RPCDebugTraceTransactionByHash(ctx context.Context, rpc, hash string) (*RPCTransactionCallTrace, error) {
	if !strings.HasPrefix(hash, "0x") {
		hash = "0x" + hash
	}
	res, err := callEthereumRPCUntilSufficient(ctx, rpc, "debug_traceTransaction", []any{hash, map[string]any{"tracer": "callTracer"}})
	if err != nil {
		return nil, err
	}
	var t *RPCTransactionCallTrace
	err = json.Unmarshal(res, &t)
	if err != nil {
		return nil, err
	}
	if err := validateCallTrace(t); err != nil {
		return nil, err
	}
	return t, nil
}

func RPCDebugTraceBlockByNumber(ctx context.Context, rpc string, height int64) ([]*RPCBlockCallTrace, error) {
	h := fmt.Sprintf("0x%x", height)
	res, err := callEthereumRPCUntilSufficient(ctx, rpc, "debug_traceBlockByNumber", []any{h, map[string]any{"tracer": "callTracer"}})
	if err != nil {
		return nil, err
	}
	var txs []*RPCBlockCallTrace
	err = json.Unmarshal(res, &txs)
	if err != nil {
		return nil, err
	}
	if txs == nil {
		return nil, ethereum.NotFound
	}
	for i, tx := range txs {
		if tx == nil {
			return nil, fmt.Errorf("missing transaction trace %d in block %d", i, height)
		}
		if err := validateCallTrace(tx.Result); err != nil {
			return nil, fmt.Errorf("invalid transaction trace %d in block %d: %w", i, height, err)
		}
	}
	return txs, nil
}

func validateCallTrace(trace *RPCTransactionCallTrace) error {
	if trace == nil {
		return fmt.Errorf("missing call trace")
	}
	if trace.Value != "" {
		if _, err := hexutil.DecodeBig(trace.Value); err != nil {
			return fmt.Errorf("invalid call trace value %q: %w", trace.Value, err)
		}
	}
	for _, child := range trace.Calls {
		if err := validateCallTrace(child); err != nil {
			return err
		}
	}
	return nil
}

func RPCGetAssetBalanceAtBlock(ctx context.Context, rpc, address, asset string, blockNumber uint64) (*big.Int, error) {
	if asset == EthereumEmptyAddress {
		return rpcGetEtherBalanceAtBlock(ctx, rpc, address, blockNumber)
	}
	return rpcGetTokenBalanceAtBlock(ctx, rpc, address, asset, blockNumber)
}

func rpcGetEtherBalanceAtBlock(ctx context.Context, rpc, address string, blockNumber uint64) (*big.Int, error) {
	blockHeight := fmt.Sprintf("0x%x", blockNumber)
	res, err := callEthereumRPCUntilSufficient(ctx, rpc, "eth_getBalance", []any{address, blockHeight})
	if err != nil {
		return nil, err
	}
	var b string
	err = json.Unmarshal(res, &b)
	if err != nil {
		return nil, err
	}
	return hexutil.DecodeBig(b)
}

func rpcGetTokenBalanceAtBlock(ctx context.Context, rpc, address, tokenAddress string, blockNumber uint64) (*big.Int, error) {
	tokenAddr := common.HexToAddress(tokenAddress)
	addr := common.HexToAddress(address)

	data, err := hex.DecodeString("70a08231")
	if err != nil {
		return nil, err
	}
	data = append(data, common.LeftPadBytes(addr.Bytes(), 32)...)
	callMsg := ethereum.CallMsg{
		To:   &tokenAddr,
		Data: data,
	}
	conn, err := ethclient.DialContext(ctx, rpc)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	height := new(big.Int).SetUint64(blockNumber)
	response, err := conn.CallContract(ctx, callMsg, height)
	if err != nil && strings.Contains(err.Error(), "execution reverted") {
		return big.NewInt(0), nil
	}
	if err != nil {
		return nil, err
	}
	n := new(big.Int).SetBytes(response)
	return n, nil
}

func GetERC20TransferLogFromBlock(ctx context.Context, rpc string, chain, height int64) ([]*Transfer, error) {
	client, err := ethclient.DialContext(ctx, rpc)
	if err != nil {
		return nil, err
	}
	defer client.Close()

	logTransferSig := []byte("Transfer(address,address,uint256)")
	logTransferSigHash := crypto.Keccak256Hash(logTransferSig)
	query := ethereum.FilterQuery{
		FromBlock: big.NewInt(height),
		ToBlock:   big.NewInt(height),
		Topics:    [][]common.Hash{{logTransferSigHash}},
	}
	contractAbi, err := ga.JSON(strings.NewReader(abi.AssetABI))
	if err != nil {
		log.Fatal(err)
	}
	logs, err := client.FilterLogs(ctx, query)
	if err != nil {
		return nil, err
	}

	ts := []*Transfer{}
	for _, vLog := range logs {
		switch {
		case len(vLog.Topics) == 3 && vLog.Topics[0].Hex() == logTransferSigHash.Hex() && len(vLog.Data) == 32:
			var event abi.AssetTransfer
			err = contractAbi.UnpackIntoInterface(&event, "Transfer", vLog.Data)
			if err != nil {
				return nil, err
			}

			tokenAddress := vLog.Address.Hex()
			assetId := GenerateAssetId(byte(chain), tokenAddress)
			t := &Transfer{
				Hash:         vLog.TxHash.Hex(),
				Index:        int64(vLog.Index) + int64(math.MaxInt32),
				TokenAddress: tokenAddress,
				AssetId:      assetId,
				Sender:       common.HexToAddress(vLog.Topics[1].Hex()).Hex(),
				Receiver:     common.HexToAddress(vLog.Topics[2].Hex()).Hex(),
				Value:        event.Value,
			}
			ts = append(ts, t)
		}
	}
	return ts, nil
}

func verifySetupChain(ctx context.Context, conn *ethclient.Client, expected int64) error {
	chainID, err := conn.ChainID(ctx)
	if err != nil {
		return err
	}
	if chainID.Cmp(big.NewInt(expected)) != 0 {
		return fmt.Errorf("unexpected setup chain %s, expected %d", chainID, expected)
	}
	return nil
}

// VerifyMultiSendCallOnly checks the shared setup contract once at observer startup.
func VerifyMultiSendCallOnly(ctx context.Context, rpc string, chain byte) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	conn, err := ethclient.DialContext(ctx, rpc)
	if err != nil {
		return err
	}
	defer conn.Close()
	err = verifySetupChain(ctx, conn, GetEvmChainID(int64(chain)))
	if err != nil {
		return err
	}
	code, err := conn.CodeAt(ctx, common.HexToAddress(EthereumMultiSendCallOnlyAddress), nil)
	if err != nil {
		return err
	}
	if crypto.Keccak256Hash(code) != common.HexToHash(multiSendCallOnlyCodeHash) {
		return fmt.Errorf("unexpected MultiSendCallOnly runtime at %s", EthereumMultiSendCallOnlyAddress)
	}
	return nil
}

func callEthereumRPCUntilSufficient(ctx context.Context, rpc, method string, params []any) ([]byte, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res, err := callEthereumRPC(ctx, rpc, method, params)
		if err == nil {
			return res, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		logger.Printf("callEthereumRPC(%s, %s, %v) => %v", rpc, method, params, err)
		if !util.CheckRetryableRPCError(err) {
			return res, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
}

func callEthereumRPC(ctx context.Context, rpc, method string, params []any) ([]byte, error) {
	client := &http.Client{Timeout: 180 * time.Second}

	body, err := json.Marshal(map[string]any{
		"method":  method,
		"params":  params,
		"id":      time.Now().UnixNano(),
		"jsonrpc": "2.0",
	})
	if err != nil {
		panic(err)
	}

	req, err := http.NewRequestWithContext(ctx, "POST", rpc, bytes.NewReader(body))
	if err != nil {
		return nil, buildRPCError(rpc, method, params, err)
	}

	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, buildRPCError(rpc, method, params, err)
	}
	defer util.CloseOrPanic(resp.Body)

	body, err = io.ReadAll(resp.Body)
	if err != nil {
		return nil, buildRPCError(rpc, method, params, err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, buildRPCError(rpc, method, params, &util.RPCResponseError{StatusCode: resp.StatusCode, Body: string(body)})
	}
	var result struct {
		Data  any `json:"result"`
		Error any `json:"error"`
	}
	err = json.Unmarshal(body, &result)
	if err != nil {
		return nil, fmt.Errorf("%v (%s)", buildRPCError(rpc, method, params, err), string(body))
	}
	if result.Error != nil {
		return nil, buildRPCError(rpc, method, params, &util.RPCResponseError{StatusCode: resp.StatusCode, Body: string(body)})
	}

	return json.Marshal(result.Data)
}

func buildRPCError(rpc, method string, params []any, err error) error {
	return fmt.Errorf("callEthereumRPC(%s, %s, %v) => %w", rpc, method, params, err)
}

func ethereumNumberToUint64(hex string) (uint64, error) {
	if !strings.HasPrefix(hex, "0x") {
		return 0, fmt.Errorf("invalid hex %s", hex)
	}
	value, success := new(big.Int).SetString(hex, 0)
	if !success {
		return 0, fmt.Errorf("invalid hex %s", hex)
	}
	if !value.IsUint64() {
		return 0, fmt.Errorf("invalid uint64 %s", hex)
	}
	return value.Uint64(), nil
}
