package keeper

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/MixinNetwork/mixin/crypto"
	"github.com/MixinNetwork/safe/common"
	"github.com/MixinNetwork/safe/keeper/store"
	"github.com/MixinNetwork/safe/mtg"
	"github.com/gofrs/uuid/v5"
	"github.com/pelletier/go-toml"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
)

func testOfflineKeeperNode(t *testing.T) *Node {
	t.Helper()
	ctx := common.EnableTestEnvironment(t.Context())
	b, err := os.ReadFile("../config/example.toml")
	require.NoError(t, err)
	var conf struct {
		Keeper *Configuration `toml:"keeper"`
		Signer struct {
			MTG *mtg.Configuration `toml:"mtg"`
		} `toml:"signer"`
	}
	require.NoError(t, toml.Unmarshal(b, &conf))

	dir := t.TempDir()
	db, err := OpenSQLite3Store(filepath.Join(dir, "keeper.sqlite3"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, db.Close()) })

	mtgDB, err := mtg.OpenSQLite3Store(filepath.Join(dir, "mtg.sqlite3"))
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, mtgDB.Close()) })

	grp, err := mtg.BuildGroup(ctx, mtgDB, conf.Keeper.MTG)
	require.NoError(t, err)
	return NewNode(db, grp, conf.Keeper, conf.Signer.MTG, nil)
}

func TestEthereumRejectsMVMRequests(t *testing.T) {
	ctx := common.EnableTestEnvironment(t.Context())
	node := testOfflineKeeperNode(t)

	proposeID := uuid.Must(uuid.NewV4()).String()
	proposeOut := coverageKeeperOutput(node, proposeID, common.ActionEthereumSafeProposeAccount, common.CurveSecp256k1ECDSAMVM, []byte{0, 1, 1, 1}, "holder")
	proposeReq, err := node.parseRequest(proposeOut)
	require.NoError(t, err)
	require.NoError(t, node.store.WriteRequestIfNotExist(ctx, proposeReq))

	txs, asset := node.processEthereumSafeProposeAccount(ctx, proposeReq)
	require.Empty(t, txs)
	require.Empty(t, asset)
	stored, err := node.store.ReadRequest(ctx, proposeID)
	require.NoError(t, err)
	require.Equal(t, uint8(common.RequestStateFailed), stored.State)

	approveID := uuid.Must(uuid.NewV4()).String()
	approveOut := coverageKeeperOutput(node, approveID, common.ActionEthereumSafeApproveAccount, common.CurveSecp256k1ECDSAMVM, make([]byte, 64), "observer")
	approveReq, err := node.parseRequest(approveOut)
	require.NoError(t, err)
	require.NoError(t, node.store.WriteRequestIfNotExist(ctx, approveReq))

	txs, asset = node.processEthereumSafeApproveAccount(ctx, approveReq)
	require.Empty(t, txs)
	require.Empty(t, asset)
	stored, err = node.store.ReadRequest(ctx, approveID)
	require.NoError(t, err)
	require.Equal(t, uint8(common.RequestStateFailed), stored.State)
}

func TestEthereumRejectsDuplicateHolderProposal(t *testing.T) {
	ctx := common.EnableTestEnvironment(t.Context())
	node := testOfflineKeeperNode(t)
	now := time.Now().UTC()

	priceAsset := uuid.Must(uuid.NewV4()).String()
	priceAmount := decimal.RequireFromString("1")
	paramsID := uuid.Must(uuid.NewV4()).String()
	paramsReq := &common.Request{
		Id:        paramsID,
		MixinHash: crypto.Sha256Hash([]byte(paramsID)),
		AssetId:   node.conf.ObserverAssetId,
		Amount:    decimal.NewFromInt(1),
		Role:      common.RequestRoleObserver,
		Action:    common.ActionObserverSetOperationParams,
		Curve:     common.CurveSecp256k1ECDSAPolygon,
		Holder:    coverageKeeperPublicKey,
		State:     common.RequestStateInitial,
		CreatedAt: now.Add(-time.Minute),
		Output:    &mtg.Action{UnifiedOutput: mtg.UnifiedOutput{OutputId: uuid.Must(uuid.NewV4()).String()}},
	}
	require.NoError(t, node.store.WriteRequestIfNotExist(ctx, paramsReq))
	require.NoError(t, node.store.WriteOperationParamsFromRequest(ctx, &store.OperationParams{
		RequestId:            paramsID,
		Chain:                common.SafeChainPolygon,
		OperationPriceAsset:  priceAsset,
		OperationPriceAmount: priceAmount,
		TransactionMinimum:   decimal.RequireFromString("0.0001"),
		CreatedAt:            paramsReq.CreatedAt,
	}, paramsReq))

	firstID := uuid.Must(uuid.NewV4()).String()
	firstReq := &common.Request{
		Id:        firstID,
		MixinHash: crypto.Sha256Hash([]byte(firstID)),
		AssetId:   priceAsset,
		Amount:    priceAmount,
		Role:      common.RequestRoleHolder,
		Action:    common.ActionEthereumSafeProposeAccount,
		Curve:     common.CurveSecp256k1ECDSAPolygon,
		Holder:    coverageKeeperPublicKey,
		State:     common.RequestStateInitial,
		CreatedAt: now,
		Output:    &mtg.Action{UnifiedOutput: mtg.UnifiedOutput{OutputId: uuid.Must(uuid.NewV4()).String()}},
	}
	require.NoError(t, node.store.WriteRequestIfNotExist(ctx, firstReq))
	require.NoError(t, node.store.WriteSafeProposalWithRequest(ctx, &store.SafeProposal{
		RequestId: firstID,
		Chain:     common.SafeChainPolygon,
		Holder:    coverageKeeperPublicKey,
		Signer:    "existing-signer",
		Observer:  "existing-observer",
		Timelock:  24 * time.Hour,
		Path:      "00000000",
		Address:   "0x1111111111111111111111111111111111111111",
		Extra:     []byte("existing"),
		Receivers: []string{uuid.Must(uuid.NewV4()).String()},
		Threshold: 1,
		CreatedAt: now,
		UpdatedAt: now,
	}, nil, firstReq))

	receiver := uuid.Must(uuid.NewV4())
	extra := append([]byte{0, 24, 1, 1}, receiver.Bytes()...)
	dupID := uuid.Must(uuid.NewV4()).String()
	dupOut := coverageKeeperOutput(node, dupID, common.ActionEthereumSafeProposeAccount, common.CurveSecp256k1ECDSAPolygon, extra, "holder")
	dupOut.AssetId = priceAsset
	dupOut.Amount = priceAmount
	dupReq, err := node.parseRequest(dupOut)
	require.NoError(t, err)
	require.NoError(t, node.store.WriteRequestIfNotExist(ctx, dupReq))

	txs, asset := node.processEthereumSafeProposeAccount(ctx, dupReq)
	require.Empty(t, txs)
	require.Empty(t, asset)

	stored, err := node.store.ReadRequest(ctx, dupID)
	require.NoError(t, err)
	require.Equal(t, uint8(common.RequestStateFailed), stored.State)
	dupProposal, err := node.store.ReadSafeProposal(ctx, dupID)
	require.NoError(t, err)
	require.Nil(t, dupProposal)
}
