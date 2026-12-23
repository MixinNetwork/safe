package keeper

import (
	"encoding/hex"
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
	now := time.Now().UTC()

	proposeID := uuid.Must(uuid.NewV4()).String()
	proposeOut := coverageKeeperOutput(node, proposeID, common.ActionEthereumSafeProposeAccount, common.CurveSecp256k1ECDSAMVM, []byte{0, 1, 1, 1}, "holder")
	_, err := node.parseRequest(proposeOut)
	require.ErrorContains(t, err, "invalid request curve")

	proposeReq := &common.Request{
		Id:        proposeID,
		MixinHash: crypto.Sha256Hash([]byte(proposeID)),
		AssetId:   proposeOut.AssetId,
		Amount:    proposeOut.Amount,
		Role:      common.RequestRoleHolder,
		Action:    common.ActionEthereumSafeProposeAccount,
		Curve:     common.CurveSecp256k1ECDSAMVM,
		Holder:    coverageKeeperPublicKey,
		ExtraHEX:  hex.EncodeToString([]byte{0, 1, 1, 1}),
		State:     common.RequestStateInitial,
		CreatedAt: now,
		Output:    proposeOut,
	}
	require.NoError(t, node.store.WriteRequestIfNotExist(ctx, proposeReq))

	txs, asset := node.processEthereumSafeProposeAccount(ctx, proposeReq)
	require.Empty(t, txs)
	require.Empty(t, asset)
	stored, err := node.store.ReadRequest(ctx, proposeID)
	require.NoError(t, err)
	require.Equal(t, uint8(common.RequestStateFailed), stored.State)

	approveID := uuid.Must(uuid.NewV4()).String()
	approveOut := coverageKeeperOutput(node, approveID, common.ActionEthereumSafeApproveAccount, common.CurveSecp256k1ECDSAMVM, make([]byte, 64), "observer")
	_, err = node.parseRequest(approveOut)
	require.ErrorContains(t, err, "invalid request curve")

	approveReq := &common.Request{
		Id:        approveID,
		MixinHash: crypto.Sha256Hash([]byte(approveID)),
		AssetId:   approveOut.AssetId,
		Amount:    approveOut.Amount,
		Role:      common.RequestRoleObserver,
		Action:    common.ActionEthereumSafeApproveAccount,
		Curve:     common.CurveSecp256k1ECDSAMVM,
		Holder:    coverageKeeperPublicKey,
		ExtraHEX:  hex.EncodeToString(make([]byte, 64)),
		State:     common.RequestStateInitial,
		CreatedAt: now,
		Output:    approveOut,
	}
	require.NoError(t, node.store.WriteRequestIfNotExist(ctx, approveReq))

	txs, asset = node.processEthereumSafeApproveAccount(ctx, approveReq)
	require.Empty(t, txs)
	require.Empty(t, asset)
	stored, err = node.store.ReadRequest(ctx, approveID)
	require.NoError(t, err)
	require.Equal(t, uint8(common.RequestStateFailed), stored.State)
}

func TestAllChainsRejectDuplicateHolderProposal(t *testing.T) {
	ctx := common.EnableTestEnvironment(t.Context())
	now := time.Now().UTC()

	type chainCase struct {
		name   string
		chain  byte
		curve  byte
		action byte
	}
	chains := []chainCase{
		{name: "bitcoin", chain: common.SafeChainBitcoin, curve: common.CurveSecp256k1ECDSABitcoin, action: common.ActionBitcoinSafeProposeAccount},
		{name: "litecoin", chain: common.SafeChainLitecoin, curve: common.CurveSecp256k1ECDSALitecoin, action: common.ActionBitcoinSafeProposeAccount},
		{name: "ethereum", chain: common.SafeChainEthereum, curve: common.CurveSecp256k1ECDSAEthereum, action: common.ActionEthereumSafeProposeAccount},
		{name: "polygon", chain: common.SafeChainPolygon, curve: common.CurveSecp256k1ECDSAPolygon, action: common.ActionEthereumSafeProposeAccount},
	}

	for _, existing := range chains {
		t.Run("existing-"+existing.name, func(t *testing.T) {
			node := testOfflineKeeperNode(t)
			priceAsset := uuid.Must(uuid.NewV4()).String()
			priceAmount := decimal.RequireFromString("1")

			for _, c := range chains {
				paramsID := uuid.Must(uuid.NewV4()).String()
				paramsReq := &common.Request{
					Id:        paramsID,
					MixinHash: crypto.Sha256Hash([]byte(paramsID)),
					AssetId:   node.conf.ObserverAssetId,
					Amount:    decimal.NewFromInt(1),
					Role:      common.RequestRoleObserver,
					Action:    common.ActionObserverSetOperationParams,
					Curve:     c.curve,
					Holder:    coverageKeeperPublicKey,
					State:     common.RequestStateInitial,
					CreatedAt: now.Add(-time.Minute),
					Output:    &mtg.Action{UnifiedOutput: mtg.UnifiedOutput{OutputId: uuid.Must(uuid.NewV4()).String()}},
				}
				require.NoError(t, node.store.WriteRequestIfNotExist(ctx, paramsReq))
				require.NoError(t, node.store.WriteOperationParamsFromRequest(ctx, &store.OperationParams{
					RequestId:            paramsID,
					Chain:                c.chain,
					OperationPriceAsset:  priceAsset,
					OperationPriceAmount: priceAmount,
					TransactionMinimum:   decimal.RequireFromString("0.0001"),
					CreatedAt:            paramsReq.CreatedAt,
				}, paramsReq))
			}

			firstID := uuid.Must(uuid.NewV4()).String()
			firstReq := &common.Request{
				Id:        firstID,
				MixinHash: crypto.Sha256Hash([]byte(firstID)),
				AssetId:   priceAsset,
				Amount:    priceAmount,
				Role:      common.RequestRoleHolder,
				Action:    existing.action,
				Curve:     existing.curve,
				Holder:    coverageKeeperPublicKey,
				State:     common.RequestStateInitial,
				CreatedAt: now,
				Output:    &mtg.Action{UnifiedOutput: mtg.UnifiedOutput{OutputId: uuid.Must(uuid.NewV4()).String()}},
			}
			require.NoError(t, node.store.WriteRequestIfNotExist(ctx, firstReq))
			require.NoError(t, node.store.WriteSafeProposalWithRequest(ctx, &store.SafeProposal{
				RequestId: firstID,
				Chain:     existing.chain,
				Holder:    coverageKeeperPublicKey,
				Signer:    "existing-signer",
				Observer:  "existing-observer",
				Timelock:  24 * time.Hour,
				Path:      "00000000",
				Address:   "existing-address-" + existing.name,
				Extra:     []byte("existing"),
				Receivers: []string{uuid.Must(uuid.NewV4()).String()},
				Threshold: 1,
				CreatedAt: now,
				UpdatedAt: now,
			}, nil, firstReq))

			for _, dup := range chains {
				t.Run("duplicate-"+dup.name, func(t *testing.T) {
					receiver := uuid.Must(uuid.NewV4())
					extra := append([]byte{0, 24, 1, 1}, receiver.Bytes()...)
					dupID := uuid.Must(uuid.NewV4()).String()
					dupOut := coverageKeeperOutput(node, dupID, dup.action, dup.curve, extra, "holder")
					dupOut.AssetId = priceAsset
					dupOut.Amount = priceAmount
					dupReq, err := node.parseRequest(dupOut)
					require.NoError(t, err)
					require.NoError(t, node.store.WriteRequestIfNotExist(ctx, dupReq))

					var txs []*mtg.Transaction
					var asset string
					switch dup.action {
					case common.ActionBitcoinSafeProposeAccount:
						txs, asset = node.processBitcoinSafeProposeAccount(ctx, dupReq)
					case common.ActionEthereumSafeProposeAccount:
						txs, asset = node.processEthereumSafeProposeAccount(ctx, dupReq)
					default:
						t.Fatalf("unexpected action %d", dup.action)
					}
					require.Empty(t, txs)
					require.Empty(t, asset)

					stored, err := node.store.ReadRequest(ctx, dupID)
					require.NoError(t, err)
					require.Equal(t, uint8(common.RequestStateFailed), stored.State)
					dupProposal, err := node.store.ReadSafeProposal(ctx, dupID)
					require.NoError(t, err)
					require.Nil(t, dupProposal)
				})
			}
		})
	}
}
