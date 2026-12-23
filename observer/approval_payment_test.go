package observer

import (
	"path/filepath"
	"testing"
	"time"

	mcrypto "github.com/MixinNetwork/mixin/crypto"
	"github.com/MixinNetwork/safe/apps/ethereum"
	"github.com/MixinNetwork/safe/common"
	keeperstore "github.com/MixinNetwork/safe/keeper/store"
	"github.com/MixinNetwork/safe/mtg"
	"github.com/fox-one/mixin-sdk-go/v3"
	"github.com/gofrs/uuid/v5"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
)

func TestObserverCheckAccountApprovalPayment(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	db, err := OpenSQLite3Store(filepath.Join(dir, "observer.sqlite3"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })
	ks, err := keeperstore.OpenSQLite3Store(filepath.Join(dir, "keeper.sqlite3"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, ks.Close()) })
	node := &Node{store: db, keeperStore: ks}

	requestID := uuid.Must(uuid.NewV4()).String()
	gs := &ethereum.GnosisSafe{
		Sequence:    24,
		Address:     "0x1111111111111111111111111111111111111111",
		RequestHash: mcrypto.Sha256Hash([]byte("guard-tx")).String(),
	}
	extra := gs.Marshal()
	payload := []byte(common.Base91Encode(extra))

	oldAsset := uuid.Must(uuid.NewV4()).String()
	newAsset := uuid.Must(uuid.NewV4()).String()
	oldAmount := decimal.RequireFromString("1.5")
	now := time.Now().UTC()
	holder := "02" + mcrypto.Sha256Hash([]byte("holder")).String()
	signer := "02" + mcrypto.Sha256Hash([]byte("signer")).String()
	observer := "02" + mcrypto.Sha256Hash([]byte("observer")).String()

	req := &common.Request{
		Id:         requestID,
		MixinHash:  mcrypto.Sha256Hash([]byte(requestID)),
		MixinIndex: 0,
		AssetId:    oldAsset,
		Amount:     oldAmount,
		Role:       common.RequestRoleHolder,
		Action:     common.ActionEthereumSafeProposeAccount,
		ExtraHEX:   "00180101e459de8b4edd44ffa119b1d707f8521a",
		Curve:      common.CurveSecp256k1ECDSAPolygon,
		Holder:     holder,
		State:      common.RequestStateInitial,
		CreatedAt:  now,
		Sequence:   10,
	}
	require.NoError(t, ks.WriteRequestIfNotExist(ctx, req))

	sp := &keeperstore.SafeProposal{
		RequestId: requestID,
		Chain:     common.SafeChainPolygon,
		Holder:    holder,
		Signer:    signer,
		Observer:  observer,
		Timelock:  24 * time.Hour,
		Path:      "00000000",
		Address:   gs.Address,
		Extra:     extra,
		Receivers: []string{uuid.Must(uuid.NewV4()).String()},
		Threshold: 1,
		CreatedAt: now,
		UpdatedAt: now,
	}

	// Ignore an unmatched payment, but require a proposal when saving a keeper response.
	op := &common.Operation{Type: common.ActionEthereumSafeApproveAccount, Curve: common.CurveSecp256k1ECDSAPolygon}
	snap := &mixin.SafeSnapshot{AssetID: oldAsset, Amount: decimal.RequireFromString("1.50000000")}
	valid, err := node.checkAccountApprovalPayment(ctx, op, snap, payload)
	require.NoError(t, err)
	require.False(t, valid)
	err = node.keeperSaveAccountProposal(ctx, common.SafeChainPolygon, extra, now)
	require.ErrorContains(t, err, "missing proposal")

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
		Holder:     observer,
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
	valid, err = node.checkAccountApprovalPayment(ctx, op, snap, payload)
	require.NoError(t, err)
	require.True(t, valid)

	// Malformed Base91 and truncated account data are ignored.
	for _, invalid := range []string{"invalid base91", common.Base91Encode(extra[:31])} {
		valid, err := node.checkAccountApprovalPayment(ctx, op, snap, []byte(invalid))
		require.NoError(t, err)
		require.False(t, valid)
	}

	// Wrong asset or wrong amount is rejected.
	valid, err = node.checkAccountApprovalPayment(ctx, op, &mixin.SafeSnapshot{AssetID: newAsset, Amount: oldAmount}, payload)
	require.NoError(t, err)
	require.False(t, valid)
	valid, err = node.checkAccountApprovalPayment(ctx, op, &mixin.SafeSnapshot{AssetID: oldAsset, Amount: decimal.RequireFromString("1.4")}, payload)
	require.NoError(t, err)
	require.False(t, valid)

	// Mismatched action/curve is rejected.
	valid, err = node.checkAccountApprovalPayment(ctx, &common.Operation{
		Type: common.ActionBitcoinSafeApproveAccount, Curve: common.CurveSecp256k1ECDSAPolygon,
	}, snap, payload)
	require.NoError(t, err)
	require.False(t, valid)

	// Mismatched stored extra (different timelock for the same address) is rejected.
	other := *gs
	other.Sequence++
	valid, err = node.checkAccountApprovalPayment(ctx, op, snap, []byte(common.Base91Encode(other.Marshal())))
	require.NoError(t, err)
	require.False(t, valid)
}
