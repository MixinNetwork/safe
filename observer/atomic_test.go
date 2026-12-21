package observer

import (
	"database/sql"
	"encoding/hex"
	"fmt"
	"math/big"
	"testing"
	"time"

	mcrypto "github.com/MixinNetwork/mixin/crypto"
	"github.com/MixinNetwork/safe/apps/ethereum"
	"github.com/MixinNetwork/safe/common"
	keeperstore "github.com/MixinNetwork/safe/keeper/store"
	"github.com/MixinNetwork/safe/mtg"
	ecrypto "github.com/ethereum/go-ethereum/crypto"
	"github.com/fox-one/mixin-sdk-go/v3"
	"github.com/gofrs/uuid/v5"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
)

func testAtomicObserverKeys(t *testing.T) ([]string, []string) {
	t.Helper()
	privs := make([]string, 0, 3)
	pubs := make([]string, 0, 3)
	for i := 1; i <= 3; i++ {
		privHex := fmt.Sprintf("%064x", i)
		key, err := ecrypto.HexToECDSA(privHex)
		require.NoError(t, err)
		privs = append(privs, privHex)
		pubs = append(pubs, hex.EncodeToString(ecrypto.CompressPubkey(&key.PublicKey)))
	}
	return privs, pubs
}

func testSignAtomicGuard(t *testing.T, privHex string, chain byte, requestID, address, observerPub string, lock time.Duration) []byte {
	t.Helper()
	observerAddr, err := ethereum.ParseEthereumCompressedPublicKey(observerPub)
	require.NoError(t, err)
	guard, err := ethereum.CreateEnableGuardTransaction(t.Context(), ethereum.GetEvmChainID(int64(chain)), requestID, address, observerAddr.Hex(), big.NewInt(int64(lock/time.Hour)))
	require.NoError(t, err)
	priv, err := ecrypto.HexToECDSA(privHex)
	require.NoError(t, err)
	hash := ethereum.HashMessageForSignature(hex.EncodeToString(guard.Message))
	sig, err := ecrypto.Sign(hash, priv)
	require.NoError(t, err)
	return ethereum.ProcessSignature(sig)
}

func testAtomicObserverNode(t *testing.T) (*Node, *SQLite3Store, *keeperstore.SQLite3Store) {
	t.Helper()
	obsStore := coverageObserverStore(t)
	ks, err := keeperstore.OpenSQLite3Store(t.TempDir() + "/keeper.sqlite3")
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ks.Close()) })
	node := &Node{
		conf:        &Configuration{},
		store:       obsStore,
		keeperStore: ks,
	}
	return node, obsStore, ks
}

func TestObserverAtomicGetSafeStatus(t *testing.T) {
	_, pubs := testAtomicObserverKeys(t)
	requestID := uuid.Must(uuid.NewV4()).String()
	legacy, _, err := ethereum.BuildGnosisSafe(t.Context(), "", pubs[0], pubs[1], pubs[2], requestID, 24*time.Hour, common.SafeChainPolygon)
	require.NoError(t, err)
	atomicSetup, err := ethereum.BuildAtomicSetup(pubs[0], pubs[1], pubs[2], requestID, 24*time.Hour, common.SafeChainPolygon)
	require.NoError(t, err)

	deployed := &Account{DeployedAt: sql.NullTime{Time: time.Now().UTC(), Valid: true}}
	undeployed := &Account{}

	require.Equal(t, "proposed", getSafeStatus(nil, nil))
	require.Equal(t, "failed", getSafeStatus(&keeperstore.Safe{Chain: common.SafeChainPolygon, State: common.RequestStateFailed, Extra: atomicSetup.Account().Marshal()}, deployed))
	require.Equal(t, "pending", getSafeStatus(&keeperstore.Safe{Chain: common.SafeChainPolygon, State: common.RequestStatePending, Extra: legacy.Marshal()}, deployed))
	require.Equal(t, "approved", getSafeStatus(&keeperstore.Safe{Chain: common.SafeChainPolygon, State: common.RequestStateDone, Extra: legacy.Marshal()}, nil))
	require.Equal(t, "approved", getSafeStatus(&keeperstore.Safe{Chain: common.SafeChainBitcoin, State: common.RequestStateDone}, nil))
	require.Equal(t, "pending", getSafeStatus(&keeperstore.Safe{Chain: common.SafeChainPolygon, State: common.RequestStateDone, Extra: atomicSetup.Account().Marshal()}, nil))
	require.Equal(t, "pending", getSafeStatus(&keeperstore.Safe{Chain: common.SafeChainEthereum, State: common.RequestStateDone, Extra: atomicSetup.Account().Marshal()}, undeployed))
	require.Equal(t, "approved", getSafeStatus(&keeperstore.Safe{Chain: common.SafeChainPolygon, State: common.RequestStateDone, Extra: atomicSetup.Account().Marshal()}, deployed))
}

func TestObserverEnableEVMAtomic(t *testing.T) {
	ctx := t.Context()
	node, _, ks := testAtomicObserverNode(t)

	require.NoError(t, ks.WriteProperty(ctx, "evm-atomic-activation-sequence", "123"))
	require.NoError(t, node.enableEVMAtomic(ctx))

	badNode, _, badKS := testAtomicObserverNode(t)
	require.NoError(t, badKS.WriteProperty(ctx, "evm-atomic-activation-sequence", "0"))
	require.Error(t, badNode.enableEVMAtomic(ctx))
}

func TestObserverCheckAccountApprovalPayment(t *testing.T) {
	ctx := t.Context()
	node, _, ks := testAtomicObserverNode(t)
	_, pubs := testAtomicObserverKeys(t)

	requestID := uuid.Must(uuid.NewV4()).String()
	setup, err := ethereum.BuildAtomicSetup(pubs[0], pubs[1], pubs[2], requestID, 24*time.Hour, common.SafeChainPolygon)
	require.NoError(t, err)
	extra := setup.Account().Marshal()

	oldAsset := uuid.Must(uuid.NewV4()).String()
	newAsset := uuid.Must(uuid.NewV4()).String()
	oldAmount := decimal.RequireFromString("1.5")
	now := time.Now().UTC()

	req := &common.Request{
		Id:         requestID,
		MixinHash:  mcrypto.Sha256Hash([]byte(requestID)),
		MixinIndex: 0,
		AssetId:    oldAsset,
		Amount:     oldAmount,
		Role:       common.RequestRoleHolder,
		Action:     common.ActionEthereumSafeProposeAccount,
		Curve:      common.CurveSecp256k1ECDSAPolygon,
		Holder:     pubs[0],
		State:      common.RequestStateInitial,
		CreatedAt:  now,
		Sequence:   10,
	}
	require.NoError(t, ks.WriteRequestIfNotExist(ctx, req))

	sp := &keeperstore.SafeProposal{
		RequestId: requestID,
		Chain:     common.SafeChainPolygon,
		Holder:    pubs[0],
		Signer:    pubs[1],
		Observer:  pubs[2],
		Timelock:  24 * time.Hour,
		Path:      "00000000",
		Address:   setup.Account().Address,
		Extra:     extra,
		Receivers: []string{uuid.Must(uuid.NewV4()).String()},
		Threshold: 1,
		CreatedAt: now,
		UpdatedAt: now,
	}
	// Missing proposal returns an error.
	op := &common.Operation{Type: common.ActionEthereumSafeApproveAccount, Curve: common.CurveSecp256k1ECDSAPolygon}
	snap := &mixin.SafeSnapshot{AssetID: oldAsset, Amount: decimal.RequireFromString("1.50000000")}
	valid, err := node.checkAccountApprovalPayment(ctx, op, snap, extra)
	require.Error(t, err)
	require.False(t, valid)

	// Persist proposal and change operation params to a new asset/price afterwards.
	require.NoError(t, ks.WriteSafeProposalWithRequest(ctx, sp, nil, &common.Request{
		Id:     requestID,
		Output: &mtg.Action{UnifiedOutput: mtg.UnifiedOutput{OutputId: uuid.Must(uuid.NewV4()).String()}},
	}))
	paramsReq := &common.Request{
		Id:         uuid.Must(uuid.NewV4()).String(),
		MixinHash:  mcrypto.Sha256Hash([]byte("params")),
		MixinIndex: 0,
		AssetId:    newAsset,
		Amount:     decimal.NewFromInt(1),
		Role:       common.RequestRoleObserver,
		Action:     common.ActionObserverSetOperationParams,
		Curve:      common.CurveSecp256k1ECDSAPolygon,
		Holder:     pubs[2],
		State:      common.RequestStateInitial,
		CreatedAt:  now.Add(time.Minute),
		Sequence:   11,
		Output:     &mtg.Action{UnifiedOutput: mtg.UnifiedOutput{OutputId: uuid.Must(uuid.NewV4()).String()}},
	}
	require.NoError(t, ks.WriteRequestIfNotExist(ctx, paramsReq))
	require.NoError(t, ks.WriteOperationParamsFromRequest(ctx, &keeperstore.OperationParams{
		RequestId:            paramsReq.Id,
		Chain:                common.SafeChainPolygon,
		OperationPriceAsset:  newAsset,
		OperationPriceAmount: decimal.RequireFromString("99"),
		TransactionMinimum:   decimal.RequireFromString("0.0001"),
		CreatedAt:            paramsReq.CreatedAt,
	}, paramsReq))

	// Original proposal payment passes even after fee/asset changed.
	valid, err = node.checkAccountApprovalPayment(ctx, op, snap, extra)
	require.NoError(t, err)
	require.True(t, valid)

	// Wrong asset or wrong amount is rejected.
	valid, err = node.checkAccountApprovalPayment(ctx, op, &mixin.SafeSnapshot{AssetID: newAsset, Amount: oldAmount}, extra)
	require.NoError(t, err)
	require.False(t, valid)
	valid, err = node.checkAccountApprovalPayment(ctx, op, &mixin.SafeSnapshot{AssetID: oldAsset, Amount: decimal.RequireFromString("1.4")}, extra)
	require.NoError(t, err)
	require.False(t, valid)

	// Mismatched action/curve is rejected.
	valid, err = node.checkAccountApprovalPayment(ctx, &common.Operation{
		Type: common.ActionBitcoinSafeApproveAccount, Curve: common.CurveSecp256k1ECDSAPolygon,
	}, snap, extra)
	require.NoError(t, err)
	require.False(t, valid)

	// Mismatched stored extra (different setup hash for same address) is rejected.
	otherSetup, err := ethereum.BuildAtomicSetup(pubs[0], pubs[1], pubs[2], uuid.Must(uuid.NewV4()).String(), 24*time.Hour, common.SafeChainPolygon)
	require.NoError(t, err)
	valid, err = node.checkAccountApprovalPayment(ctx, op, snap, otherSetup.Account().Marshal())
	require.NoError(t, err)
	require.False(t, valid)
}

func TestObserverHTTPApproveAtomicAccount(t *testing.T) {
	ctx := t.Context()
	node, obsStore, ks := testAtomicObserverNode(t)
	privs, pubs := testAtomicObserverKeys(t)

	requestID := uuid.Must(uuid.NewV4()).String()
	setup, err := ethereum.BuildAtomicSetup(pubs[0], pubs[1], pubs[2], requestID, 24*time.Hour, common.SafeChainPolygon)
	require.NoError(t, err)
	addr := setup.Account().Address
	now := time.Now().UTC()

	req := &common.Request{
		Id:         requestID,
		MixinHash:  mcrypto.Sha256Hash([]byte(requestID)),
		MixinIndex: 0,
		AssetId:    uuid.Must(uuid.NewV4()).String(),
		Amount:     decimal.NewFromInt(1),
		Role:       common.RequestRoleHolder,
		Action:     common.ActionEthereumSafeProposeAccount,
		Curve:      common.CurveSecp256k1ECDSAPolygon,
		Holder:     pubs[0],
		State:      common.RequestStateInitial,
		CreatedAt:  now,
		Sequence:   10,
		Output:     &mtg.Action{UnifiedOutput: mtg.UnifiedOutput{OutputId: uuid.Must(uuid.NewV4()).String()}},
	}
	require.NoError(t, ks.WriteRequestIfNotExist(ctx, req))
	sp := &keeperstore.SafeProposal{
		RequestId: requestID,
		Chain:     common.SafeChainPolygon,
		Holder:    pubs[0],
		Signer:    pubs[1],
		Observer:  pubs[2],
		Timelock:  24 * time.Hour,
		Path:      "00000000",
		Address:   addr,
		Extra:     setup.Account().Marshal(),
		Receivers: []string{uuid.Must(uuid.NewV4()).String()},
		Threshold: 1,
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, ks.WriteSafeProposalWithRequest(ctx, sp, nil, req))
	require.NoError(t, obsStore.WriteAccountProposalIfNotExists(ctx, addr, now))

	// Signature from wrong key is rejected.
	badSig := testSignAtomicGuard(t, privs[1], common.SafeChainPolygon, requestID, addr, pubs[2], 24*time.Hour)
	require.Error(t, node.httpApproveSafeAccount(ctx, addr, hex.EncodeToString(badSig)))
	acc, err := obsStore.ReadAccount(ctx, addr)
	require.NoError(t, err)
	require.False(t, acc.Signature.Valid)

	// Valid holder signature is accepted and stored.
	goodSig := testSignAtomicGuard(t, privs[0], common.SafeChainPolygon, requestID, addr, pubs[2], 24*time.Hour)
	goodHex := hex.EncodeToString(goodSig)
	require.NoError(t, node.httpApproveSafeAccount(ctx, addr, goodHex))
	acc, err = obsStore.ReadAccount(ctx, addr)
	require.NoError(t, err)
	require.True(t, acc.Signature.Valid)
	require.Equal(t, goodHex, acc.Signature.String)
}

func TestObserverDeployAtomicSafeAndPendingDepositGuard(t *testing.T) {
	ctx := t.Context()
	node, obsStore, ks := testAtomicObserverNode(t)
	_, pubs := testAtomicObserverKeys(t)

	requestID := uuid.Must(uuid.NewV4()).String()
	setup, err := ethereum.BuildAtomicSetup(pubs[0], pubs[1], pubs[2], requestID, 24*time.Hour, common.SafeChainPolygon)
	require.NoError(t, err)
	addr := setup.Account().Address
	extra := setup.Account().Marshal()
	now := time.Now().UTC()

	req := &common.Request{
		Id:         requestID,
		MixinHash:  mcrypto.Sha256Hash([]byte(requestID)),
		MixinIndex: 0,
		AssetId:    uuid.Must(uuid.NewV4()).String(),
		Amount:     decimal.NewFromInt(1),
		Role:       common.RequestRoleObserver,
		Action:     common.ActionEthereumSafeApproveAccount,
		Curve:      common.CurveSecp256k1ECDSAPolygon,
		Holder:     pubs[0],
		State:      common.RequestStateInitial,
		CreatedAt:  now,
		Sequence:   10,
		Output:     &mtg.Action{UnifiedOutput: mtg.UnifiedOutput{OutputId: uuid.Must(uuid.NewV4()).String()}},
	}
	require.NoError(t, ks.WriteRequestIfNotExist(ctx, req))
	safe := &keeperstore.Safe{
		Holder:      pubs[0],
		Chain:       common.SafeChainPolygon,
		Signer:      pubs[1],
		Observer:    pubs[2],
		Timelock:    24 * time.Hour,
		Path:        "00000000",
		Address:     addr,
		Extra:       extra,
		Receivers:   []string{uuid.Must(uuid.NewV4()).String()},
		Threshold:   1,
		RequestId:   requestID,
		Nonce:       0,
		State:       common.RequestStateDone,
		SafeAssetId: uuid.Must(uuid.NewV4()).String(),
		CreatedAt:   now,
		UpdatedAt:   now,
	}
	require.NoError(t, ks.WriteSafeWithRequest(ctx, safe, nil, req))

	// Inconsistent extra is rejected before any RPC call.
	otherSetup, err := ethereum.BuildAtomicSetup(pubs[0], pubs[1], pubs[2], uuid.Must(uuid.NewV4()).String(), 24*time.Hour, common.SafeChainPolygon)
	require.NoError(t, err)
	require.ErrorContains(t, node.deployEthereumGnosisSafeAccount(ctx, otherSetup.Account().Marshal()), "inconsistent keeper response")

	// Pending deposit confirmation defers while observer account is missing or undeployed.
	require.NoError(t, obsStore.WriteAssetMeta(ctx, &Asset{
		AssetId:   common.SafePolygonChainId,
		MixinId:   mcrypto.Sha256Hash([]byte(common.SafePolygonChainId)).String(),
		AssetKey:  ethereum.EthereumEmptyAddress,
		Symbol:    "POL",
		Name:      "Polygon",
		Decimals:  ethereum.ValuePrecision,
		Chain:     common.SafeChainPolygon,
		CreatedAt: now,
	}))
	deposit := &Deposit{
		TransactionHash: "0x" + mcrypto.Sha256Hash([]byte("dep")).String(),
		OutputIndex:     0,
		AssetId:         common.SafePolygonChainId,
		AssetAddress:    ethereum.EthereumEmptyAddress,
		Amount:          "1",
		Receiver:        addr,
		Sender:          ethereum.EthereumEmptyAddress,
		State:           common.RequestStateInitial,
		Chain:           common.SafeChainPolygon,
		Holder:          pubs[0],
		Category:        common.ActionObserverHolderDeposit,
		RequestId:       uuid.Must(uuid.NewV4()).String(),
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	require.NoError(t, node.ethereumConfirmPendingDeposit(ctx, deposit))

	require.NoError(t, obsStore.WriteAccountProposalIfNotExists(ctx, addr, now))
	require.NoError(t, node.ethereumConfirmPendingDeposit(ctx, deposit))
}
