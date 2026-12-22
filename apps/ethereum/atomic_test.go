package ethereum

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MixinNetwork/safe/apps/ethereum/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/stretchr/testify/require"
)

func atomicOwners(t *testing.T) []string {
	t.Helper()
	var result []string
	for i := 1; i <= 3; i++ {
		key, err := crypto.HexToECDSA(fmt.Sprintf("%064x", i))
		require.NoError(t, err)
		result = append(result, hex.EncodeToString(crypto.CompressPubkey(&key.PublicKey)))
	}
	return result
}

func TestAtomicSetupEncodingAndPrediction(t *testing.T) {
	require.Equal(t, guardStorageSlot, crypto.Keccak256Hash([]byte("guard_manager.guard.address")).Hex())
	keys := atomicOwners(t)
	setup, err := newAtomicSafe(keys[0], keys[1], keys[2], 24*time.Hour, ChainEthereum)
	require.NoError(t, err)
	account, err := BuildGnosisSafe(keys[0], keys[1], keys[2], 24*time.Hour, ChainEthereum)
	require.NoError(t, err)
	wire := []byte("MSA\x00\x00\x00\x18\x00\x2a" + account.Address)
	require.Equal(t, wire, account.Marshal())
	restored, err := UnmarshalGnosisSafe(wire)
	require.NoError(t, err)
	require.Equal(t, account, restored)
	badPrefix := account.Marshal()
	badPrefix[0]++
	prefixLen := len(SafeAccountPrefix)
	withHash := append(account.Marshal(), []byte("\x00\x40"+crypto.Keccak256Hash(nil).Hex()[2:])...)
	for _, bad := range [][]byte{badPrefix, withHash, withHash[prefixLen:], wire[prefixLen:], wire[:len(wire)-1], append(wire, 0), wire[:prefixLen]} {
		_, err = UnmarshalGnosisSafe(bad)
		require.Error(t, err)
	}
	safeABI, err := abi.GnosisSafeMetaData.GetAbi()
	require.NoError(t, err)
	method := safeABI.Methods["setup"]
	require.Equal(t, method.ID, setup.initializer[:4])
	args, err := method.Inputs.Unpack(setup.initializer[4:])
	require.NoError(t, err)
	owners, _ := GetSortedSafeOwners(keys[0], keys[1], keys[2])
	for i, addr := range args[0].([]common.Address) {
		require.Equal(t, owners[i], addr.Hex())
	}
	require.Equal(t, big.NewInt(2), args[1])
	require.Equal(t, common.HexToAddress(EthereumMultiSendCallOnlyAddress), args[2])
	require.Equal(t, common.HexToAddress(EthereumCompatibilityFallbackHandlerAddress), args[4])
	batch, err := unpackMultiSendData(args[3].([]byte))
	require.NoError(t, err)
	require.Len(t, batch, 85+36+85+68)
	require.Equal(t, make([]byte, 53), batch[:53])
	require.Equal(t, crypto.Keccak256([]byte("setGuard(address)"))[:4], batch[85:89])
	guard := common.HexToAddress(EthereumSafeGuardAddress)
	require.Equal(t, guard, common.BytesToAddress(batch[89:121]))
	second := batch[121:]
	require.Zero(t, second[0])
	require.Equal(t, guard, common.BytesToAddress(second[1:21]))
	require.Equal(t, make([]byte, 32), second[21:53])
	guardABI, err := abi.MixinSafeGuardMetaData.GetAbi()
	require.NoError(t, err)
	require.Equal(t, guardABI.Methods["guardSafe"].ID, second[85:89])
	require.Equal(t, setup.observer, common.BytesToAddress(second[89:121]))
	require.Equal(t, big.NewInt(24), new(big.Int).SetBytes(second[121:]))

	// Cross-check CREATE2 against the factory salt and bytecode layout.
	salt := crypto.Keccak256(crypto.Keccak256(setup.initializer), packSaltArguments(new(big.Int).SetBytes(common.FromHex(predeterminedSaltNonce))))
	codeHash := crypto.Keccak256(common.FromHex(accountContractCode), packSafeArguments(EthereumSafeL2Address))
	hash := crypto.Keccak256([]byte{0xff}, common.FromHex(EthereumSafeProxyFactoryAddress), salt, codeHash)
	require.Equal(t, account.Address, common.BytesToAddress(hash).Hex())
	require.Equal(t, "0x699D99b0167BE09aE39D7A214Fbae1C6eea108e9", account.Address)
	payment, err := CreateTransaction(t.Context(), TypeETHTx, 1, securityTestRequestID, account.Address, securityTestReceiver, EthereumEmptyAddress, "1", big.NewInt(0))
	require.NoError(t, err)
	parsed, err := UnmarshalSafeTransaction(payment.Marshal())
	require.NoError(t, err)
	require.Zero(t, parsed.Nonce.Sign())
}

func TestAtomicSetupProposal(t *testing.T) {
	keys := atomicOwners(t)
	_, err := BuildGnosisSafe(keys[0], "invalid", keys[2], time.Hour, ChainEthereum)
	require.Error(t, err)
	for _, badLock := range []time.Duration{0, -time.Hour, 90 * time.Minute, TimeLockMaximum + time.Hour} {
		_, err = BuildGnosisSafe(keys[0], keys[1], keys[2], badLock, ChainEthereum)
		require.Error(t, err)
	}
	_, err = BuildGnosisSafe(keys[0], keys[0], keys[2], time.Hour, ChainEthereum)
	require.Error(t, err)
	_, err = BuildGnosisSafe(keys[0], keys[1], keys[1], time.Hour, ChainEthereum)
	require.Error(t, err)

	setup, err := BuildGnosisSafe(keys[0], keys[1], keys[2], time.Hour, ChainEthereum)
	require.NoError(t, err)
	saved, err := LoadAtomicSafe(keys[0], keys[1], keys[2], setup.Address, time.Hour, ChainEthereum)
	require.NoError(t, err)
	require.Equal(t, setup.Address, saved.address.Hex())

	_, err = LoadAtomicSafe(keys[0], keys[1], keys[2], "not-an-address", time.Hour, ChainEthereum)
	require.Error(t, err)
	_, err = LoadAtomicSafe(keys[0], keys[1], keys[2], EthereumEmptyAddress, time.Hour, ChainEthereum)
	require.Error(t, err)
	_, err = LoadAtomicSafe(keys[0], keys[1], keys[2], setup.Address, 2*time.Hour, ChainEthereum)
	require.Error(t, err)
	_, err = LoadAtomicSafe(keys[0], keys[1], keys[2], setup.Address, 0, ChainEthereum)
	require.Error(t, err)
	_, err = LoadAtomicSafe(keys[0], keys[0], keys[2], setup.Address, time.Hour, ChainEthereum)
	require.Error(t, err)
}

func TestAtomicApprovalSignature(t *testing.T) {
	// Generated with go-safe-sdk for test keys 1, 2, 3. The message only
	// depends on the proposal ID and address, so both chains share vectors.
	keys := atomicOwners(t)
	for _, tc := range []struct {
		hours     int
		signature string
	}{
		{1, "b5a95e67c0c1ea4b4ddffc6425a013238263c9157ee04ed963f09a31eadc4e2a0ffb2c9bda6b49ce8dedaa8ed0dc5d7c31dcf89b40f5f469ad079b0d842872d420"},
		{24, "d40d4c0568eb753886534b34efe7428c2aa468d01f8512b142053cc25e5d4f601999fc3277208108380a937191363b78f6e675468044ab92b6365ec0a9f1bc591f"},
		{8760, "cf0dfbb135c986cb755b76fdcb547bf77e4c4d562a627f80ce8c600bc3da060d25d0c778786480d02601389dcda8872b0f778b4dbec73e3390b732fc323fea251f"},
	} {
		for _, chain := range []byte{ChainEthereum, ChainPolygon} {
			t.Run(fmt.Sprintf("%d/%dh", chain, tc.hours), func(t *testing.T) {
				setup, err := BuildGnosisSafe(keys[0], keys[1], keys[2], time.Duration(tc.hours)*time.Hour, chain)
				require.NoError(t, err)
				sig, err := hex.DecodeString(tc.signature)
				require.NoError(t, err)
				require.Len(t, sig, 65)
				for _, v := range []byte{0, 1, 27, 28, 31, 32, 255} {
					sig[64] = v
					require.NoError(t, VerifyAtomicApproval(keys[0], securityTestRequestID, setup.Address, sig), "V=%d", v)
				}
				require.Error(t, VerifyAtomicApproval(keys[0], securityTestRequestID, setup.Address, sig[:64]))
				require.Error(t, VerifyAtomicApproval(keys[0], securityTestRequestID, setup.Address, append(sig, 0)))
				sig[0] ^= 1
				require.Error(t, VerifyAtomicApproval(keys[0], securityTestRequestID, setup.Address, sig))
			})
		}
	}
}

func TestAtomicApprovalRejectsPreviousMessages(t *testing.T) {
	const address = "0x699D99b0167BE09aE39D7A214Fbae1C6eea108e9"
	holder := atomicOwners(t)[0]
	key, err := crypto.HexToECDSA(fmt.Sprintf("%064x", 1))
	require.NoError(t, err)
	text := []byte("APPROVE:" + securityTestRequestID + ":" + address)
	require.Equal(t, crypto.Keccak256(text), GetAccountApprovalHash(securityTestRequestID, address))

	// Even a correctly formatted Safe signature over the raw text must fail.
	sig, err := crypto.Sign(HashMessageForSignature(hex.EncodeToString(text)), key)
	require.NoError(t, err)
	require.Error(t, VerifyAtomicApproval(holder, securityTestRequestID, address, ProcessSignature(sig)))

	guardSig, err := hex.DecodeString("ddc65e92f48bd7d2fcb7dba350251082060772fb43af52846fe4d4460f09f02c351415dc5268c36c4616a5dc4f86b52371e3caa4ec1a1082fc5bc14ebec40a0e20")
	require.NoError(t, err)
	require.Error(t, VerifyAtomicApproval(holder, securityTestRequestID, address, guardSig))
}

func TestAtomicSetupRPC(t *testing.T) {
	keys := atomicOwners(t)
	setup, err := LoadAtomicSafe(keys[0], keys[1], keys[2], "0x699D99b0167BE09aE39D7A214Fbae1C6eea108e9", 24*time.Hour, ChainEthereum)
	require.NoError(t, err)
	safeABI, err := abi.GnosisSafeMetaData.GetAbi()
	require.NoError(t, err)
	guardABI, err := abi.MixinSafeGuardMetaData.GetAbi()
	require.NoError(t, err)
	for _, scenario := range []string{
		"already deployed", "already deployed mismatch", "already deployed nonce", "verify at block", "wrong chain", "mined", "reverted", "missing block", "cancelled",
		"implementation", "guard", "getOwners", "getThreshold", "nonce",
		"safeObserver", "safeTimelock", "safeLastTxTime",
	} {
		t.Run(scenario, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			alreadyDeployed := scenario == "already deployed" || scenario == "already deployed mismatch" || scenario == "already deployed nonce"
			var codeChecks, broadcasts, receipts atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req struct {
					ID     json.RawMessage
					Method string
					Params []json.RawMessage
				}
				err := json.NewDecoder(r.Body).Decode(&req)
				if err != nil {
					t.Error(err)
					return
				}
				if alreadyDeployed {
					switch req.Method {
					case "eth_chainId", "eth_getCode", "eth_blockNumber", "eth_getStorageAt", "eth_call":
					default:
						t.Errorf("unexpected RPC for deployed Safe: %s", req.Method)
						return
					}
				}
				var result any
				switch req.Method {
				case "eth_chainId":
					result = "0x1"
					if scenario == "wrong chain" {
						result = "0x89"
					}
				case "eth_blockNumber":
					result = "0x2a"
				case "eth_getCode":
					var addr common.Address
					err = json.Unmarshal(req.Params[0], &addr)
					if err != nil {
						t.Error(err)
						return
					}
					switch addr {
					case setup.address:
						codeChecks.Add(1)
						result = "0x"
						if alreadyDeployed {
							result = "0x01"
						}
					case common.HexToAddress(EthereumSafeProxyFactoryAddress):
						result = "0x01"
					default:
						t.Errorf("unexpected code lookup for %s", addr)
					}
				case "eth_gasPrice", "eth_maxPriorityFeePerGas":
					result = "0x10"
				case "eth_estimateGas":
					result = "0x100000"
				case "eth_getTransactionCount":
					result = "0x0"
				case "eth_sendRawTransaction":
					broadcasts.Add(1)
					var raw string
					err = json.Unmarshal(req.Params[0], &raw)
					if err != nil {
						t.Error(err)
						return
					}
					result = crypto.Keccak256Hash(common.FromHex(raw))
				case "eth_getTransactionReceipt":
					attempt := receipts.Add(1)
					if scenario == "cancelled" {
						cancel()
						return
					}
					if scenario == "mined" && attempt == 1 {
						break // Still pending. The next poll returns the mined receipt.
					}
					receipt := &types.Receipt{Status: types.ReceiptStatusSuccessful, BlockNumber: big.NewInt(42), Logs: []*types.Log{}}
					err = json.Unmarshal(req.Params[0], &receipt.TxHash)
					if err != nil {
						t.Error(err)
						return
					}
					switch scenario {
					case "reverted":
						receipt.Status = types.ReceiptStatusFailed
					case "missing block":
						receipt.BlockNumber = nil
					}
					result = receipt
				case "eth_getStorageAt":
					var slot common.Hash
					err = json.Unmarshal(req.Params[1], &slot)
					if err != nil {
						t.Error(err)
						return
					}
					value := common.HexToAddress(EthereumSafeL2Address)
					field := "implementation"
					if slot == common.HexToHash(guardStorageSlot) {
						value = common.HexToAddress(EthereumSafeGuardAddress)
						field = "guard"
					}
					if scenario == field || (scenario == "already deployed mismatch" && field == "guard") {
						value = common.Address{}
					}
					result = common.BytesToHash(value.Bytes()).Hex()
				case "eth_call":
					var call struct {
						To    common.Address
						Input string
					}
					err = json.Unmarshal(req.Params[0], &call)
					if err != nil {
						t.Error(err)
						return
					}
					contract := safeABI
					if call.To == common.HexToAddress(EthereumSafeGuardAddress) {
						contract = guardABI
					}
					method, err := contract.MethodById(common.FromHex(call.Input))
					if err != nil {
						t.Error(err)
						return
					}
					var value any
					switch method.Name {
					case "getOwners":
						value = setup.owners
						if scenario == method.Name {
							value = setup.owners[:2]
						}
					case "safeObserver":
						value = setup.observer
						if scenario == method.Name {
							value = common.Address{}
						}
					default:
						n := map[string]int64{"getThreshold": 2, "nonce": 0, "safeTimelock": 24, "safeLastTxTime": 12345}[method.Name]
						if scenario == method.Name || (scenario == "already deployed nonce" && method.Name == "nonce") {
							n = 0
							if method.Name == "nonce" {
								n = 1
							}
						}
						value = big.NewInt(n)
					}
					data, err := method.Outputs.Pack(value)
					if err != nil {
						t.Error(err)
						return
					}
					result = "0x" + hex.EncodeToString(data)
				default:
					t.Errorf("unexpected RPC method %s", req.Method)
					return
				}
				if req.Method == "eth_call" || req.Method == "eth_getStorageAt" {
					if scenario == "reverted" || scenario == "missing block" || scenario == "cancelled" || (scenario == "mined" && receipts.Load() < 2) {
						t.Error("checked setup before a successful receipt")
					}
					if string(req.Params[len(req.Params)-1]) != `"0x2a"` {
						t.Errorf("unbound block %s", req.Params)
					}
				}
				err = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
				if err != nil {
					t.Error(err)
				}
			}))
			defer server.Close()
			deploy := func() error {
				return GetOrDeployAtomicSafe(ctx, server.URL, fmt.Sprintf("%064x", 4), keys[0], keys[1], keys[2], setup.address.Hex(), 24*time.Hour, ChainEthereum)
			}
			switch scenario {
			case "wrong chain":
				require.ErrorContains(t, deploy(), "unexpected setup chain")
			case "already deployed":
				for range 2 {
					require.NoError(t, deploy())
				}
				require.EqualValues(t, 2, codeChecks.Load())
				require.Zero(t, broadcasts.Load())
			case "already deployed mismatch", "already deployed nonce":
				require.ErrorIs(t, deploy(), ErrAtomicSetupMismatch)
				require.Zero(t, broadcasts.Load())
			case "verify at block":
				require.NoError(t, setup.VerifyAt(t.Context(), server.URL, 42))
			case "mined":
				require.NoError(t, deploy())
				require.EqualValues(t, 1, codeChecks.Load())
				require.EqualValues(t, 1, broadcasts.Load())
				require.EqualValues(t, 2, receipts.Load())
			case "reverted":
				require.ErrorContains(t, deploy(), "reverted")
			case "missing block":
				require.ErrorContains(t, deploy(), "invalid deployment block")
			case "cancelled":
				require.ErrorIs(t, deploy(), context.Canceled)
			case "guard":
				require.ErrorIs(t, deploy(), ErrAtomicSetupMismatch)
			default:
				require.ErrorIs(t, setup.VerifyAt(t.Context(), server.URL, 42), ErrAtomicSetupMismatch)
			}
		})
	}
}
