package observer

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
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

func TestObserverAtomicDeployAt(t *testing.T) {
	ctx := t.Context()
	store := coverageObserverStore(t)
	conf := testObserverConfiguration(t)
	before := time.Now().UTC()
	node := NewNode(store, nil, conf, nil, nil, nil)
	require.WithinRange(t, node.evmAtomicDeployAt, before, time.Now().UTC())
	value, err := store.ReadProperty(ctx, "evm-atomic-deploy-at")
	require.NoError(t, err)
	require.Equal(t, node.evmAtomicDeployAt.Format(time.RFC3339Nano), value)

	restarted := NewNode(store, nil, conf, nil, nil, nil)
	require.Equal(t, node.evmAtomicDeployAt, restarted.evmAtomicDeployAt)
}

func TestObserverAtomicDeployAtErrors(t *testing.T) {
	ctx := t.Context()
	node := &Node{store: coverageObserverStore(t)}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	require.ErrorIs(t, node.initEVMAtomicDeployAt(canceled), context.Canceled)
	require.True(t, node.evmAtomicDeployAt.IsZero())

	conf := testObserverConfiguration(t)
	for _, value := range []string{"invalid", "0001-01-01T00:00:00Z"} {
		require.NoError(t, node.store.WriteProperty(ctx, evmAtomicDeployKey, value))
		require.PanicsWithError(t, fmt.Sprintf("initialize EVM atomic deployment time: invalid %s: %q", evmAtomicDeployKey, value), func() {
			NewNode(node.store, nil, conf, nil, nil, nil)
		})
		stored, err := node.store.ReadProperty(ctx, evmAtomicDeployKey)
		require.NoError(t, err)
		require.Equal(t, value, stored)
	}
}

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

func testSignAtomicApproval(t *testing.T, privHex, requestID, address string) []byte {
	t.Helper()
	priv, err := ecrypto.HexToECDSA(privHex)
	require.NoError(t, err)
	message := ethereum.GetAccountApprovalHash(requestID, address)
	hash := ethereum.HashMessageForSignature(hex.EncodeToString(message))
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
	gs, err := ethereum.BuildGnosisSafe(pubs[0], pubs[1], pubs[2], 24*time.Hour, common.SafeChainPolygon)
	require.NoError(t, err)

	deployed := &Account{DeployedAt: sql.NullTime{Time: time.Now().UTC(), Valid: true}}
	undeployed := &Account{}

	atomicProposal := &keeperstore.SafeProposal{Chain: common.SafeChainPolygon, Address: gs.Address, Timelock: 24 * time.Hour, Extra: gs.Marshal()}
	legacyProposal := &keeperstore.SafeProposal{Chain: common.SafeChainPolygon, Extra: testLegacyAccountExtra()}
	bitcoinProposal := &keeperstore.SafeProposal{Chain: common.SafeChainBitcoin}
	done := &keeperstore.Safe{State: common.RequestStateDone}
	require.Equal(t, "proposed", getSafeStatus(atomicProposal, nil, undeployed))
	require.Equal(t, "failed", getSafeStatus(atomicProposal, &keeperstore.Safe{State: common.RequestStateFailed}, deployed))
	require.Equal(t, "failed", getSafeStatus(legacyProposal, nil, undeployed))
	require.Equal(t, "failed", getSafeStatus(legacyProposal, &keeperstore.Safe{State: common.RequestStatePending}, undeployed))
	require.Equal(t, "failed", getSafeStatus(legacyProposal, done, undeployed))
	require.Equal(t, "approved", getSafeStatus(legacyProposal, done, deployed))
	require.Equal(t, "approved", getSafeStatus(bitcoinProposal, done, nil))
	require.Equal(t, "pending", getSafeStatus(atomicProposal, done, nil))
	require.Equal(t, "pending", getSafeStatus(atomicProposal, done, undeployed))
	require.Equal(t, "approved", getSafeStatus(atomicProposal, done, deployed))
}

func TestObserverCanApproveEthereumProposal(t *testing.T) {
	_, pubs := testAtomicObserverKeys(t)
	at := time.Date(2026, 12, 22, 4, 0, 0, 123, time.UTC)
	for _, chain := range []byte{common.SafeChainEthereum, common.SafeChainPolygon} {
		gs, err := ethereum.BuildGnosisSafe(pubs[0], pubs[1], pubs[2], 24*time.Hour, chain)
		require.NoError(t, err)
		sp := &keeperstore.SafeProposal{
			Chain: chain, Address: gs.Address, Timelock: 24 * time.Hour, Extra: gs.Marshal(),
			CreatedAt: at.Add(time.Nanosecond),
		}
		node := &Node{}
		require.False(t, node.canApproveEthereumProposal(sp), "uninitialized, chain %d", chain)
		node.evmAtomicDeployAt = at
		require.True(t, node.canApproveEthereumProposal(sp), "after, chain %d", chain)
		sp.CreatedAt = at
		require.False(t, node.canApproveEthereumProposal(sp), "equal, chain %d", chain)
		sp.CreatedAt = at.Add(-time.Nanosecond)
		require.False(t, node.canApproveEthereumProposal(sp), "before, chain %d", chain)
		sp.CreatedAt = at.Add(time.Nanosecond)
		sp.Extra = testLegacyAccountExtra()
		require.False(t, node.canApproveEthereumProposal(sp), "legacy, chain %d", chain)
	}
}

func testLegacyAccountExtra() []byte {
	return []byte("\x00\x00\x00\x18\x00\x2a0x163ddFa96aD7a4a0F8fe22918df4F9c69E6A1a17\x00\x40" + mcrypto.Sha256Hash([]byte("legacy guard")).String())
}

func TestObserverRejectsLegacyDeployment(t *testing.T) {
	require.ErrorContains(t, (&Node{}).deployEthereumGnosisSafeAccount(t.Context(), testLegacyAccountExtra()), "invalid EVM account prefix")
}

func TestObserverCheckAccountApprovalPayment(t *testing.T) {
	ctx := t.Context()
	node, _, ks := testAtomicObserverNode(t)
	_, pubs := testAtomicObserverKeys(t)

	requestID := uuid.Must(uuid.NewV4()).String()
	gs, err := ethereum.BuildGnosisSafe(pubs[0], pubs[1], pubs[2], 24*time.Hour, common.SafeChainPolygon)
	require.NoError(t, err)
	extra := gs.Marshal()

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
		ExtraHEX:   "4d534100180101e459de8b4edd44ffa119b1d707f8521a",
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
		Address:   gs.Address,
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

	// Mismatched stored extra (different timelock for the same address) is rejected.
	other := *gs
	other.Sequence++
	valid, err = node.checkAccountApprovalPayment(ctx, op, snap, other.Marshal())
	require.NoError(t, err)
	require.False(t, valid)
}

func TestObserverHTTPApproveAtomicAccount(t *testing.T) {
	ctx := t.Context()
	node, obsStore, ks := testAtomicObserverNode(t)
	privs, pubs := testAtomicObserverKeys(t)

	requestID := uuid.Must(uuid.NewV4()).String()
	gs, err := ethereum.BuildGnosisSafe(pubs[0], pubs[1], pubs[2], 24*time.Hour, common.SafeChainPolygon)
	require.NoError(t, err)
	addr := gs.Address
	now := time.Now().UTC()

	req := &common.Request{
		Id:         requestID,
		MixinHash:  mcrypto.Sha256Hash([]byte(requestID)),
		MixinIndex: 0,
		AssetId:    uuid.Must(uuid.NewV4()).String(),
		Amount:     decimal.NewFromInt(1),
		Role:       common.RequestRoleHolder,
		Action:     common.ActionEthereumSafeProposeAccount,
		ExtraHEX:   "4d534100180101e459de8b4edd44ffa119b1d707f8521a",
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
		Extra:     gs.Marshal(),
		Receivers: []string{uuid.Must(uuid.NewV4()).String()},
		Threshold: 1,
		CreatedAt: now,
		UpdatedAt: now,
	}
	require.NoError(t, ks.WriteSafeProposalWithRequest(ctx, sp, nil, req))
	require.NoError(t, obsStore.WriteAccountProposalIfNotExists(ctx, addr, now))

	// A valid signature must still respect the deployment cutoff.
	goodSig := testSignAtomicApproval(t, privs[0], requestID, addr)
	goodHex := hex.EncodeToString(goodSig)
	for _, cutoff := range []time.Time{{}, now, now.Add(time.Second)} {
		node.evmAtomicDeployAt = cutoff
		require.ErrorContains(t, node.httpApproveSafeAccount(ctx, addr, goodHex), "invalid EVM account proposal")
	}
	node.evmAtomicDeployAt = now.Add(-time.Second)

	// The account endpoint includes both times alongside the signer and observer keys.
	for i, role := range []byte{common.RequestRoleSigner, common.RequestRoleObserver} {
		key := &common.Request{
			Id:        uuid.Must(uuid.NewV4()).String(),
			MixinHash: mcrypto.Sha256Hash([]byte(pubs[i+1])),
			AssetId:   req.AssetId,
			Amount:    req.Amount,
			Role:      role,
			Action:    common.ActionObserverAddKey,
			Curve:     common.CurveSecp256k1ECDSAEthereum,
			Holder:    pubs[i+1],
			State:     common.RequestStateInitial,
			CreatedAt: now,
			Sequence:  uint64(i + 1),
			Output:    &mtg.Action{UnifiedOutput: mtg.UnifiedOutput{OutputId: uuid.Must(uuid.NewV4()).String()}},
		}
		require.NoError(t, ks.WriteRequestIfNotExist(ctx, key))
		require.NoError(t, ks.WriteKeyFromRequest(ctx, key, int(role), make([]byte, 32), common.RequestFlagNone))
	}
	rec := httptest.NewRecorder()
	r := httptest.NewRequestWithContext(ctx, http.MethodGet, "/accounts/"+requestID, nil)
	node.httpGetAccount(rec, r, map[string]string{"id": requestID})
	require.Equal(t, http.StatusOK, rec.Code)
	var body struct {
		ProposedAt time.Time `json:"proposed_at"`
		DeployAt   time.Time `json:"evm_atomic_deploy_at"`
	}
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &body))
	require.Equal(t, sp.CreatedAt, body.ProposedAt)
	require.Equal(t, node.evmAtomicDeployAt, body.DeployAt)

	// Signature from wrong key is rejected.
	badSig := testSignAtomicApproval(t, privs[1], requestID, addr)
	require.Error(t, node.httpApproveSafeAccount(ctx, addr, hex.EncodeToString(badSig)))
	acc, err := obsStore.ReadAccount(ctx, addr)
	require.NoError(t, err)
	require.False(t, acc.Signature.Valid)

	// Valid holder signature is accepted and stored.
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
	gs, err := ethereum.BuildGnosisSafe(pubs[0], pubs[1], pubs[2], 24*time.Hour, common.SafeChainPolygon)
	require.NoError(t, err)
	addr := gs.Address
	extra := gs.Marshal()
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
	other := *gs
	other.Sequence++
	require.ErrorContains(t, node.deployEthereumGnosisSafeAccount(ctx, other.Marshal()), "inconsistent keeper response")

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
