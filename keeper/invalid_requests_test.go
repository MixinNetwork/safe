package keeper

import (
	"context"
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

	for _, tc := range []struct {
		name   string
		action byte
		role   string
		extra  []byte
	}{
		{"propose", common.ActionEthereumSafeProposeAccount, "holder", testRecipient()},
		{"approve", common.ActionEthereumSafeApproveAccount, "observer", make([]byte, 64)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := uuid.Must(uuid.NewV4()).String()
			out := coverageKeeperOutput(node, id, tc.action, common.CurveSecp256k1ECDSAMVM, tc.extra, tc.role)
			_, err := node.parseRequest(out)
			require.ErrorContains(t, err, "invalid request curve")

			txs, asset := node.ProcessOutput(ctx, out)
			require.Empty(t, txs)
			require.Empty(t, asset)
			stored, err := node.store.ReadRequest(ctx, id)
			require.NoError(t, err)
			require.Nil(t, stored)
		})
	}
}

func requireFailedAccountRequest(t *testing.T, ctx context.Context, node *Node, id string, out *mtg.Action) {
	t.Helper()
	txs, asset := node.ProcessOutput(ctx, out)
	require.Empty(t, txs)
	require.Empty(t, asset)
	stored, err := node.store.ReadRequest(ctx, id)
	require.NoError(t, err)
	require.NotNil(t, stored)
	require.Equal(t, uint8(common.RequestStateFailed), stored.State)
	proposal, err := node.store.ReadSafeProposal(ctx, id)
	require.NoError(t, err)
	require.Nil(t, proposal)
}

func TestEthereumAccountRejectsBitcoinCurve(t *testing.T) {
	ctx := common.EnableTestEnvironment(t.Context())
	node := testOfflineKeeperNode(t)

	// Bitcoin is a valid request curve, so the Ethereum handlers must reject it.
	id := uuid.Must(uuid.NewV4()).String()
	out := coverageKeeperOutput(node, id, common.ActionEthereumSafeProposeAccount, common.CurveSecp256k1ECDSABitcoin, testRecipient(), "holder")
	requireFailedAccountRequest(t, ctx, node, id, out)

	id = uuid.Must(uuid.NewV4()).String()
	out = coverageKeeperOutput(node, id, common.ActionEthereumSafeApproveAccount, common.CurveSecp256k1ECDSABitcoin, make([]byte, 64), "observer")
	requireFailedAccountRequest(t, ctx, node, id, out)
}

func TestAccountProposalRejectsRegisteredKeyAsHolder(t *testing.T) {
	for _, tc := range []struct {
		name   string
		role   byte
		action byte
	}{
		{"signer", common.RequestRoleSigner, common.OperationTypeKeygenOutput},
		{"observer", common.RequestRoleObserver, common.ActionObserverAddKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := common.EnableTestEnvironment(t.Context())
			node := testOfflineKeeperNode(t)
			testUpdateAccountPrice(ctx, require.New(t), node)
			testEthereumUpdateAccountPrice(ctx, require.New(t), node)

			extra := make([]byte, 34)
			extra[0] = tc.role
			keyID := uuid.Must(uuid.NewV4()).String()
			keyOut := coverageKeeperOutput(node, keyID, tc.action, common.CurveSecp256k1ECDSAEthereum, extra, tc.name)
			node.ProcessOutput(ctx, keyOut)
			key, err := node.store.ReadKey(ctx, coverageKeeperPublicKey)
			require.NoError(t, err)
			require.NotNil(t, key)
			require.Equal(t, tc.role, key.Role)
			require.False(t, key.Holder.Valid)

			price := decimal.NewFromFloat(testAccountPriceAmount)
			for _, action := range []byte{common.ActionBitcoinSafeProposeAccount, common.ActionEthereumSafeProposeAccount} {
				id := uuid.Must(uuid.NewV4()).String()
				out := testBuildHolderRequest(ctx, node, id, key.Public, action, testAccountPriceAssetId, testRecipient(), price)
				requireFailedAccountRequest(t, ctx, node, id, out)
			}
			proposal, err := node.store.ReadSafeProposalByHolder(ctx, key.Public)
			require.NoError(t, err)
			require.Nil(t, proposal)
			after, err := node.store.ReadKey(ctx, key.Public)
			require.NoError(t, err)
			require.Equal(t, key, after)
		})
	}
}

func TestAccountProposalRejectsObserverChangeAfterFailure(t *testing.T) {
	for _, tc := range []struct {
		name     string
		action   byte
		keyCurve byte
	}{
		{"bitcoin", common.ActionBitcoinSafeProposeAccount, common.CurveSecp256k1ECDSABitcoin},
		{"polygon", common.ActionEthereumSafeProposeAccount, common.CurveSecp256k1ECDSAEthereum},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := common.EnableTestEnvironment(t.Context())
			node := testOfflineKeeperNode(t)
			testUpdateAccountPrice(ctx, require.New(t), node)
			testEthereumUpdateAccountPrice(ctx, require.New(t), node)

			signer := testPublicKey(testBitcoinKeyAccountantPrivate)
			observer := testPublicKey(testBitcoinKeyObserverPrivate)
			other := testPublicKey(testBitcoinKeyDummyHolderPrivate)
			newID := func() string { return uuid.Must(uuid.NewV4()).String() }
			signerExtra := make([]byte, 34)
			signerExtra[0] = common.RequestRoleSigner
			signerOut := testBuildSignerOutput(ctx, node, newID(), signer, common.OperationTypeKeygenOutput, signerExtra, tc.keyCurve)
			node.ProcessOutput(ctx, signerOut)
			observerExtra := make([]byte, 34)
			observerExtra[0] = common.RequestRoleObserver
			observerExtra[33] = common.RequestFlagCustomObserverKey
			observerOut := testBuildObserverRequest(ctx, node, newID(), observer, common.ActionObserverAddKey, observerExtra, tc.keyCurve)
			node.ProcessOutput(ctx, observerOut)

			price := decimal.NewFromFloat(testAccountPriceAmount)
			proposal := func(id, pref string) *mtg.Action {
				extra := append(testRecipient(), common.DecodeHexOrPanic(pref)...)
				return testBuildHolderRequest(ctx, node, id, coverageKeeperPublicKey, tc.action, testAccountPriceAssetId, extra, price)
			}
			req, err := node.parseRequest(proposal(newID(), observer))
			require.NoError(t, err)
			used, err := node.store.CheckHolderUsed(ctx, req.Holder, req.Curve, observer)
			require.NoError(t, err)
			require.False(t, used)

			// Key assignment commits before the proposal is saved.
			require.NoError(t, node.store.WriteRequestIfNotExist(ctx, req))
			s, o, err := node.store.AssignSignerAndObserverToHolder(ctx, req, SafeKeyBackupMaturity, observer)
			require.NoError(t, err)
			require.Equal(t, signer, s)
			require.Equal(t, observer, o)
			require.NoError(t, node.store.FailRequest(ctx, req, "", nil))

			id := newID()
			requireFailedAccountRequest(t, ctx, node, id, proposal(id, other))
			for _, pref := range []string{"", observer, other} {
				used, err := node.store.CheckHolderUsed(ctx, req.Holder, req.Curve, pref)
				require.NoError(t, err)
				require.Equal(t, pref == other, used, "observer preference %q", pref)
			}
			s, o, err = node.store.AssignSignerAndObserverToHolder(ctx, req, SafeKeyBackupMaturity, "")
			require.NoError(t, err)
			require.Equal(t, signer, s)
			require.Equal(t, observer, o)
		})
	}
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
					requireFailedAccountRequest(t, ctx, node, dupID, dupOut)
				})
			}
		})
	}
}
