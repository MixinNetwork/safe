package ethereum

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/MixinNetwork/safe/apps/ethereum/abi"
	"github.com/ethereum/go-ethereum/accounts"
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

func signApprovalText(t *testing.T, message string) []byte {
	t.Helper()
	key, err := crypto.HexToECDSA(fmt.Sprintf("%064x", 1))
	require.NoError(t, err)
	sig, err := crypto.Sign(accounts.TextHash([]byte(message)), key)
	require.NoError(t, err)
	sig[64] += 27
	return sig
}

func TestAtomicApprovalSignature(t *testing.T) {
	keys := atomicOwners(t)
	// Legacy Guard signatures generated by go-safe-sdk 1353d69fd04f.
	for _, tc := range []struct {
		chain       byte
		hours       int
		legacyGuard string
	}{
		{ChainEthereum, 1, "d791ff04c9411a4ffc27641104f7bd091645716d337ae2e12bb0823efd6f4d3d00e5e29d4b887384cb3ba51cebaac7054fd505ee4b7de26897a01922352e64fa1f"},
		{ChainEthereum, 24, "ddc65e92f48bd7d2fcb7dba350251082060772fb43af52846fe4d4460f09f02c351415dc5268c36c4616a5dc4f86b52371e3caa4ec1a1082fc5bc14ebec40a0e20"},
		{ChainEthereum, 8760, "5640f50913d788dccccf32c1bc0c52951cff692b3493b1725362b054a9df9b2741f8cbb99d8a91105915e3e56aa67313dba546a218d0d3388c208ca0dd83541b1f"},
		{ChainPolygon, 1, "5bd41b07681dc155d6054927b5f252b425f7cec4460ccc097da8a01afd69c36f5e8fd02c20afea2f8b38aadf5ae9ffe9d44638972b022757899643f7f1dde49b1f"},
		{ChainPolygon, 24, "6b99f1d6c0f6158289e0e200d753751a84330693e12dcab6b27aa71e2f70ce3826f4e7230cafca01e5ef73a6d6dfda1f167ba8aea122c509807de229b3419abf1f"},
		{ChainPolygon, 8760, "8e6a7a0d2f9245241ef7b341e6616bb504963e65b52257525c7af77372ca1638586d46c6ffaffd5a81a34be837424f22b5acd6d9c2590a06d66071828d3de2cc1f"},
	} {
		t.Run(fmt.Sprintf("%d/%dh", tc.chain, tc.hours), func(t *testing.T) {
			lock := time.Duration(tc.hours) * time.Hour
			setup, err := BuildGnosisSafe(keys[0], keys[1], keys[2], lock, tc.chain)
			require.NoError(t, err)
			sig := signApprovalText(t, "APPROVE:"+securityTestRequestID+":"+setup.Address)
			require.NoError(t, VerifyAtomicApproval(keys[0], securityTestRequestID, setup.Address, sig))
			legacy, err := hex.DecodeString(tc.legacyGuard)
			require.NoError(t, err)
			require.Error(t, VerifyAtomicApproval(keys[0], securityTestRequestID, setup.Address, legacy))
		})
	}
}

func TestAtomicApprovalExactMessage(t *testing.T) {
	const address = "0x699D99b0167BE09aE39D7A214Fbae1C6eea108e9"
	const message = "APPROVE:" + securityTestRequestID + ":" + address
	holder := atomicOwners(t)[0]
	require.NoError(t, VerifyAtomicApproval(holder, securityTestRequestID, address, signApprovalText(t, message)))
	for _, text := range []string{
		"APPROVE:137:" + securityTestRequestID + ":" + address,
		"APPROVE:" + securityTestRequestID + ":" + strings.ToLower(address),
		message + "\n",
	} {
		sig := signApprovalText(t, text)
		require.Error(t, VerifyAtomicApproval(holder, securityTestRequestID, address, sig), text)
	}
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
