package keeper

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/MixinNetwork/mixin/crypto"
	"github.com/MixinNetwork/safe/apps/ethereum"
	"github.com/MixinNetwork/safe/common"
	"github.com/MixinNetwork/safe/keeper/store"
	"github.com/MixinNetwork/safe/mtg"
	gc "github.com/ethereum/go-ethereum/common"
	"github.com/gofrs/uuid/v5"
	"github.com/shopspring/decimal"
	"github.com/stretchr/testify/require"
)

const (
	// Public test fixture. Never use this holder for real funds.
	testEthereumAtomicKeyHolder      = "768a352413a090a789b31c5b20c4acbd0370d7fc7fd9fd74e2689b1a5faf3064"
	testEthereumAtomicBondAssetId    = "28dea280-3eeb-35ee-ae82-b9e850b82c58"
	testEthereumAtomicSafeAddress    = "0xe7C8C1B5F20fDe3896B4443a71C014c7E69e520D"
	testEthereumAtomicDepositAmount  = "0.001234"
	testEthereumAtomicTransferAmount = "0.0011"
	testEthereumAtomicDepositHash    = "0xc517a628a6e1adbd92b248224cfae8ce17eba1a496fe0398019d358f3acdae6b"
)

func testEnableEVMAtomic(ctx context.Context, require *require.Assertions, node *Node) {
	id := uuid.Must(uuid.NewV4()).String()
	holder := testEthereumPublicKey(testEthereumKeyDummyHolder)
	out := testBuildObserverRequest(ctx, node, id, holder, common.ActionObserverEnableEVMAtomic, nil, common.CurveSecp256k1ECDSAEthereum)
	testStep(ctx, require, node, out)

	seq, err := node.store.ReadEVMAtomicActivationSequence(ctx)
	require.NoError(err)
	require.Equal(out.Sequence, seq)

	// A second output for the same activation must leave the original boundary intact.
	retry := testBuildObserverRequest(ctx, node, id, holder, common.ActionObserverEnableEVMAtomic, nil, common.CurveSecp256k1ECDSAEthereum)
	retry.OutputId = common.UniqueId(id, "retry")
	retry.TransactionHash = crypto.Sha256Hash([]byte(retry.OutputId)).String()
	txs, asset := node.ProcessOutput(ctx, retry)
	require.Empty(txs)
	require.Empty(asset)
	result, handled, err := node.store.ReadActionResult(ctx, retry.OutputId, id)
	require.NoError(err)
	require.True(handled)
	require.NotNil(result)
	require.Empty(result.Transactions)

	// A second activation with a new random ID must fail and keep the first effective sequence.
	secondID := uuid.Must(uuid.NewV4()).String()
	second := testBuildObserverRequest(ctx, node, secondID, holder, common.ActionObserverEnableEVMAtomic, nil, common.CurveSecp256k1ECDSAEthereum)
	testStep(ctx, require, node, second)
	secondReq, err := node.store.ReadRequest(ctx, secondID)
	require.NoError(err)
	require.NotNil(secondReq)
	require.EqualValues(common.RequestStateFailed, secondReq.State)

	seq, err = node.store.ReadEVMAtomicActivationSequence(ctx)
	require.NoError(err)
	require.Equal(out.Sequence, seq)

	activation, err := node.store.ReadRequest(ctx, id)
	require.NoError(err)
	require.NotNil(activation)
	require.True(activation.IsEVMAtomicActivation())
	require.EqualValues(common.RequestStateDone, activation.State)
	require.Equal(out.Sequence, activation.Sequence)
	sequence++
}

func TestEthereumAtomicKeeper(t *testing.T) {
	require := require.New(t)
	t.Log("Preparing Keeper keys and Polygon account proposal")
	ctx, node, db, mpc, signers := testEthereumPrepareKeys(t)
	testEnableEVMAtomic(ctx, require, node)
	observer := testEthereumPublicKey(testEthereumKeyObserver)
	sp := testEthereumAtomicProposeAccount(ctx, require, node, mpc, observer)

	deployer := os.Getenv("MVM_DEPLOYER")
	rpc, assetId := node.ethereumParams(sp.Chain)
	t.Logf("Proposal %s ready, checking Polygon RPC and MultiSendCallOnly", sp.Address)
	err := ethereum.VerifyMultiSendCallOnly(ctx, rpc, sp.Chain)
	require.NoError(err, "verify Polygon MultiSendCallOnly")

	// Observer sends the approval only after the deployed bond is visible on Mixin.
	t.Log("Checking or deploying the Polygon bond")
	bond := testDeployBondContractForHolder(ctx, require, node, sp.Holder, assetId, deployer)
	require.Equal(testEthereumAtomicBondAssetId, bond.AssetId)
	require.EqualValues(common.SafeChainPolygon, bond.Chain)
	require.EqualValues(ethereum.ValuePrecision, bond.Decimals)
	t.Logf("Polygon bond %s, asset ID %s", bond.AssetKey, bond.AssetId)

	t.Log("Sending account approval to Keeper")
	safe := testEthereumAtomicApproveAccount(ctx, require, node, sp)
	require.Equal(bond.AssetId, safe.SafeAssetId)
	// t.Logf("Checking or deploying Polygon Safe %s, timelock %s, Keeper nonce %d (timeout 3m)", safe.Address, safe.Timelock, safe.Nonce)
	// err = ethereum.GetOrDeployAtomicSafe(ctx, rpc, deployer, safe.Holder, safe.Signer, safe.Observer, safe.Address, safe.Timelock, safe.Chain)
	// require.NoError(err, "deploy Polygon Safe %s", safe.Address)

	testEthereumAtomicDeposit(t, ctx, node, db, safe)

	t.Logf("Proposing a transfer of %s POL to %s", testEthereumAtomicTransferAmount, testEthereumTransactionReceiver)
	id := uuid.Must(uuid.NewV4()).String()
	tx := testEthereumProposeTransfer(ctx, require, node, safe.Holder, safe.SafeAssetId, id, testEthereumAtomicTransferAmount)
	require.Equal(safe.Address, tx.SafeAddress)
	require.Zero(tx.Nonce.Sign())
	signed := testEthereumSignTransfer(ctx, require, node, tx.RequestHash, testEthereumAtomicKeyHolder, signers)
	require.True(ethereum.CheckTransactionPartiallySignedBy(signed.RawTransaction, safe.Holder))
	require.True(ethereum.CheckTransactionPartiallySignedBy(signed.RawTransaction, safe.Signer))

	// Keeper advances its nonce when signing completes, before Observer broadcasts.
	safe, err = node.store.ReadSafe(ctx, safe.Holder)
	require.NoError(err)
	require.NotNil(safe)
	require.Equal(int64(1), safe.Nonce)
	balance, err := node.store.ReadEthereumBalance(ctx, safe.Address, assetId, safe.SafeAssetId)
	require.NoError(err)
	require.Equal("0.000134", ethereum.UnitAmount(balance.BigBalance(), ethereum.ValuePrecision))

	st, err := ethereum.UnmarshalSafeTransaction(common.DecodeHexOrPanic(signed.RawTransaction))
	require.NoError(err)
	require.Equal(tx.GetTransactionHash(), st.GetTransactionHash())
	require.EqualValues(137, st.ChainID)
}

func testEthereumAtomicProposeAccount(ctx context.Context, require *require.Assertions, node *Node, signer, observer string) *store.SafeProposal {
	id := uuid.Must(uuid.NewV4()).String()
	holder := testEthereumPublicKey(testEthereumAtomicKeyHolder)
	price := decimal.NewFromFloat(testAccountPriceAmount)
	out := testBuildHolderRequest(ctx, node, id, holder, common.ActionEthereumSafeProposeAccount, testAccountPriceAssetId, testRecipient(), price)
	testStep(ctx, require, node, out)
	testSpareKeys(ctx, require, node, 0, 0, 0, common.CurveSecp256k1ECDSAEthereum)

	sp, err := node.store.ReadSafeProposal(ctx, id)
	require.NoError(err)
	require.NotNil(sp)
	require.EqualValues(common.SafeChainPolygon, sp.Chain)
	require.Equal(holder, sp.Holder)
	require.Equal(signer, sp.Signer)
	require.Equal(observer, sp.Observer)
	require.Equal(testTimelockDuration, sp.Timelock)
	require.Equal([]string{testSafeBondReceiverId}, sp.Receivers)
	require.EqualValues(1, sp.Threshold)

	b := testReadObserverResponse(ctx, require, node, id, common.ActionEthereumSafeProposeAccount)
	require.Equal(sp.Extra, b)
	gs, err := ethereum.UnmarshalGnosisSafe(b)
	require.NoError(err)
	require.EqualValues(ethereum.SafeVersionAtomic, gs.Version)
	require.Equal(testEthereumAtomicSafeAddress, gs.Address)
	require.Equal(sp.Address, gs.Address)
	require.Empty(gs.RequestHash)
	require.NotEmpty(gs.SetupHash)
	tx, err := node.store.ReadTransactionByRequestId(ctx, id)
	require.NoError(err)
	require.Nil(tx)
	return sp
}

func testEthereumAtomicApprovalExtra(ctx context.Context, require *require.Assertions, sp *store.SafeProposal) (*ethereum.SafeTransaction, []byte) {
	// The SDK still signs the Guard message, but Keeper needs no MPC round for setup.
	observer, err := ethereum.ParseEthereumCompressedPublicKey(sp.Observer)
	require.NoError(err)
	hours := big.NewInt(int64(sp.Timelock / time.Hour))
	guard, err := ethereum.CreateEnableGuardTransaction(ctx, 137, sp.RequestId, sp.Address, observer.Hex(), hours)
	require.NoError(err)
	signature := testEthereumSignMessage(require, testEthereumAtomicKeyHolder, guard.Message)
	return guard, append(uuid.Must(uuid.FromString(sp.RequestId)).Bytes(), signature...)
}

func testEthereumAtomicApproveAccount(ctx context.Context, require *require.Assertions, node *Node, sp *store.SafeProposal) *store.Safe {
	guard, extra := testEthereumAtomicApprovalExtra(ctx, require, sp)
	err := ethereum.VerifyAtomicApproval(ctx, sp.Holder, sp.Observer, sp.RequestId, sp.Address, sp.Timelock, sp.Chain, extra[16:])
	require.NoError(err)
	id := uuid.Must(uuid.NewV4()).String()
	out := testBuildObserverRequest(ctx, node, id, sp.Holder, common.ActionEthereumSafeApproveAccount, extra, common.CurveSecp256k1ECDSAPolygon)
	testStep(ctx, require, node, out)

	safe, err := node.store.ReadSafe(ctx, sp.Holder)
	require.NoError(err)
	require.NotNil(safe)
	require.Equal(id, safe.RequestId)
	require.EqualValues(SafeStateApproved, safe.State)
	require.Equal(sp.Chain, safe.Chain)
	require.Equal(sp.Address, safe.Address)
	require.Equal(sp.Holder, safe.Holder)
	require.Equal(sp.Signer, safe.Signer)
	require.Equal(sp.Observer, safe.Observer)
	require.Equal(sp.Timelock, safe.Timelock)
	require.Equal(sp.Receivers, safe.Receivers)
	require.Equal(sp.Threshold, safe.Threshold)
	require.Equal(sp.Extra, safe.Extra)
	require.Zero(safe.Nonce)
	b := testReadObserverResponse(ctx, require, node, id, common.ActionEthereumSafeApproveAccount)
	require.Equal(safe.Extra, b)
	requests, err := node.store.ListAllSignaturesForTransaction(ctx, guard.RequestHash, common.RequestStateInitial)
	require.NoError(err)
	require.Empty(requests)
	return safe
}

func testEthereumAtomicDeposit(t *testing.T, ctx context.Context, node *Node, db *mtg.SQLite3Store, safe *store.Safe) {
	t.Helper()
	require := require.New(t)
	hash, err := crypto.HashFromString(strings.TrimPrefix(strings.ToLower(testEthereumAtomicDepositHash), "0x"))
	require.NoError(err)
	txHash := "0x" + hash.String()
	rpc, assetId := node.ethereumParams(safe.Chain)
	tx, err := ethereum.RPCGetTransactionByHash(ctx, rpc, txHash)
	require.NoError(err)
	require.NotNil(tx)
	require.Positive(tx.BlockHeight, "deposit %s is not mined", txHash)

	// Replay at the first finalized deposit block. The fixture has since
	// executed a transfer, so its current nonce no longer represents setup.
	const height = 99139636
	require.GreaterOrEqual(uint64(height), tx.BlockHeight)
	require.True(ethereum.CheckFinalization(height-tx.BlockHeight+1, safe.Chain))
	account, err := ethereum.LoadAtomicSafe(safe.Holder, safe.Signer, safe.Observer, safe.Address, safe.Timelock, safe.Chain)
	require.NoError(err)
	t.Logf("Verifying Polygon Safe %s at block %d", safe.Address, height)
	err = account.VerifyAt(ctx, rpc, height)
	require.NoError(err, "verify atomic Safe %s at block %d", safe.Address, height)
	testEthereumUpdateNetworkStatus(ctx, require, node, height, "5fb3bec7fe881c10745b949a3572e3eb984717b3afcb40393c9f6677b135efa1")

	trace, err := ethereum.RPCDebugTraceTransactionByHash(ctx, rpc, txHash)
	require.NoError(err)
	transfers, _ := ethereum.LoopCalls(safe.Chain, assetId, txHash, trace, 0)
	amount := ethereum.ParseAmount(testEthereumAtomicDepositAmount, ethereum.ValuePrecision)
	var transfer *ethereum.Transfer
	for _, tr := range transfers {
		if tr.TokenAddress == ethereum.EthereumEmptyAddress && tr.Receiver == safe.Address && tr.Value.Cmp(amount) == 0 {
			transfer = tr
			break
		}
	}
	require.NotNil(transfer, "no transfer of %s POL to %s in %s", testEthereumAtomicDepositAmount, safe.Address, txHash)

	bondAmount := decimal.RequireFromString(testEthereumAtomicDepositAmount)
	output, err := testWriteOutput(ctx, db, node.conf.AppId, safe.SafeAssetId, testGenerateDummyExtra(node), sequence, bondAmount)
	require.NoError(err)
	node.ProcessOutput(ctx, &mtg.Action{UnifiedOutput: *output})

	extra := testEthereumAtomicDepositExtra(hash, transfer)
	id := uuid.Must(uuid.NewV4()).String()
	out := testBuildObserverRequest(ctx, node, id, safe.Holder, common.ActionObserverHolderDeposit, extra, common.CurveSecp256k1ECDSAPolygon)
	testStep(ctx, require, node, out)

	deposit, err := node.store.ReadDeposit(ctx, txHash, transfer.Index)
	require.NoError(err)
	require.NotNil(deposit)
	require.EqualValues(common.RequestStateDone, deposit.State)
	require.Equal(safe.Holder, deposit.Holder)
	require.Equal(safe.Address, deposit.Receiver)
	require.Equal(transfer.Sender, deposit.Sender)
	require.Equal(assetId, deposit.AssetId)
	require.Equal(amount.String(), deposit.Amount)
	balance, err := node.store.ReadEthereumBalance(ctx, safe.Address, assetId, safe.SafeAssetId)
	require.NoError(err)
	require.Equal(testEthereumAtomicDepositAmount, ethereum.UnitAmount(balance.BigBalance(), ethereum.ValuePrecision))
}

func testEthereumAtomicDepositExtra(hash crypto.Hash, transfer *ethereum.Transfer) []byte {
	extra := []byte{common.SafeChainPolygon}
	extra = append(extra, uuid.Must(uuid.FromString(transfer.AssetId)).Bytes()...)
	extra = append(extra, hash[:]...)
	extra = append(extra, gc.HexToAddress(transfer.TokenAddress).Bytes()...)
	extra = binary.BigEndian.AppendUint64(extra, uint64(transfer.Index))
	return append(extra, transfer.Value.Bytes()...)
}

func TestAtomicDepositExtra(t *testing.T) {
	hash := crypto.Sha256Hash([]byte("polygon deposit"))
	transfer := &ethereum.Transfer{
		AssetId:      common.SafePolygonChainId,
		TokenAddress: ethereum.EthereumEmptyAddress,
		Index:        2,
		Value:        ethereum.ParseAmount(testEthereumAtomicDepositAmount, ethereum.ValuePrecision),
	}
	extra := testEthereumAtomicDepositExtra(hash, transfer)
	deposit, err := parseDepositExtra(&common.Request{
		Curve: common.CurveSecp256k1ECDSAPolygon, ExtraHEX: hex.EncodeToString(extra),
	})
	require.NoError(t, err)
	require.Equal(t, "0x"+hash.String(), deposit.Hash)
	require.Equal(t, transfer.AssetId, deposit.Asset)
	require.Equal(t, transfer.TokenAddress, deposit.AssetAddress)
	require.EqualValues(t, transfer.Index, deposit.Index)
	require.Equal(t, "1234000000000000", deposit.Amount.String())
}

func TestAtomicSafeProposal(t *testing.T) {
	node := &Node{}
	require.EqualValues(t, common.RequestRoleHolder, node.getActionRole(common.ActionEthereumSafeProposeAccount))
	require.EqualValues(t, common.RequestRoleObserver, node.getActionRole(common.ActionEthereumSafeApproveAccount))
	require.EqualValues(t, 130, common.ActionEthereumSafeProposeAccount)
	require.EqualValues(t, 131, common.ActionEthereumSafeApproveAccount)
	signer := testEthereumPublicKey(testEthereumKeyDummyHolder)
	observer := testEthereumPublicKey(testEthereumKeyObserver)
	req := &common.Request{
		Id: "0ca34767-3a70-4a28-afd9-51c9bce4ecf5", Holder: testEthereumPublicKey(testEthereumAtomicKeyHolder),
		Action: common.ActionEthereumSafeProposeAccount, Curve: common.CurveSecp256k1ECDSAPolygon,
		ExtraHEX: "00180101e459de8b4edd44ffa119b1d707f8521a" + observer,
	}
	ctx := common.EnableTestEnvironment(t.Context())
	cfg, err := req.ParseMixinRecipient(ctx, nil, req.ExtraBytes())
	require.NoError(t, err)
	require.Equal(t, observer, cfg.Observer)
	require.Equal(t, 24*time.Hour, cfg.Timelock)
	chain := common.SafeCurveChain(req.Curve)
	setup, err := ethereum.BuildAtomicSetup(req.Holder, signer, observer, req.Id, cfg.Timelock, chain)
	require.NoError(t, err)
	gs := setup.Account()
	sp := &store.SafeProposal{
		RequestId: req.Id, Chain: chain, Holder: req.Holder, Signer: signer, Observer: observer,
		Timelock: cfg.Timelock, Address: gs.Address, Extra: gs.Marshal(),
	}
	account, err := ethereum.UnmarshalGnosisSafe(sp.Extra)
	require.NoError(t, err)
	require.EqualValues(t, ethereum.SafeVersionAtomic, account.Version)
	require.Empty(t, account.RequestHash)
	require.NotEmpty(t, account.SetupHash)
	require.Equal(t, sp.Address, account.Address)
	guard, extra := testEthereumAtomicApprovalExtra(ctx, require.New(t), sp)
	require.Len(t, extra, 16+65)
	require.Equal(t, req.Id, uuid.FromBytesOrNil(extra[:16]).String())
	verify := func(p *store.SafeProposal, signature []byte) error {
		return ethereum.VerifyAtomicApproval(ctx, p.Holder, p.Observer, p.RequestId, p.Address, p.Timelock, p.Chain, signature)
	}
	sig := extra[16:]
	require.NoError(t, verify(sp, sig))
	wrongSig := testEthereumSignMessage(require.New(t), testEthereumKeyDummyHolder, guard.Message)
	require.Error(t, verify(sp, wrongSig))
	require.Error(t, verify(sp, sig[:64]))
	setupSig := testEthereumSignMessage(require.New(t), testEthereumAtomicKeyHolder, common.DecodeHexOrPanic(account.SetupHash))
	require.Error(t, verify(sp, setupSig))
	_, legacyGuard, err := ethereum.BuildGnosisSafe(ctx, "", sp.Holder, sp.Signer, sp.Observer, sp.RequestId, sp.Timelock, sp.Chain)
	require.NoError(t, err)
	legacySig := testEthereumSignMessage(require.New(t), testEthereumAtomicKeyHolder, legacyGuard.Message)
	require.Error(t, verify(sp, legacySig))

	// The SDK signs the Guard message. Only its inputs are needed from the proposal.
	approval := &store.SafeProposal{
		Holder: sp.Holder, Observer: sp.Observer, Chain: sp.Chain, Address: sp.Address,
		Timelock: sp.Timelock, RequestId: "b568a84b-1f67-4e14-b76f-a4b28f3bb271",
	}
	require.NoError(t, verify(approval, sig))
	for _, change := range []func(*store.SafeProposal){
		func(p *store.SafeProposal) { p.Timelock += time.Hour },
		func(p *store.SafeProposal) { p.Holder = signer },
		func(p *store.SafeProposal) { p.Observer = signer },
		func(p *store.SafeProposal) { p.Chain = common.SafeChainEthereum },
		func(p *store.SafeProposal) { p.Address = ethereum.EthereumEmptyAddress },
	} {
		altered := *sp
		change(&altered)
		require.Error(t, verify(&altered, sig))
	}
}

func TestAtomicProposalTimelock(t *testing.T) {
	ctx := common.EnableTestEnvironment(t.Context())
	req := &common.Request{Action: common.ActionEthereumSafeProposeAccount}
	for _, hours := range []uint16{0, 8761} {
		extra := testRecipient()
		binary.BigEndian.PutUint16(extra, hours)
		_, err := req.ParseMixinRecipient(ctx, nil, extra)
		require.Error(t, err)
	}
}

// The same untagged request can have a saved legacy result from before the upgrade.
func TestEthereumProposalKeepsStoredVersion(t *testing.T) {
	ctx := common.EnableTestEnvironment(t.Context())
	signer := testEthereumPublicKey(testEthereumKeyDummyHolder)
	observer := testEthereumPublicKey(testEthereumKeyObserver)
	const activationSequence uint64 = 100
	for _, chain := range []byte{common.SafeChainEthereum, common.SafeChainPolygon} {
		req := &common.Request{
			Id: "0ca34767-3a70-4a28-afd9-51c9bce4ecf5", Holder: testEthereumPublicKey(testEthereumAtomicKeyHolder),
			Action: common.ActionEthereumSafeProposeAccount, Curve: common.SafeChainCurve(chain),
		}
		cfg, err := req.ParseMixinRecipient(ctx, nil, testRecipient())
		require.NoError(t, err)
		require.Empty(t, cfg.Observer)
		legacy, guard, err := ethereum.BuildGnosisSafe(ctx, "", req.Holder, signer, observer, req.Id, cfg.Timelock, chain)
		require.NoError(t, err)
		stored := legacy.Marshal()
		for _, tc := range []struct {
			activationSequence uint64
			sequence           uint64
		}{{0, 101}, {activationSequence, 99}, {activationSequence, 100}} {
			req.Sequence = tc.sequence
			proposal, tx, err := buildEthereumAccountProposal(ctx, req, tc.activationSequence, signer, observer, cfg.Timelock)
			require.NoError(t, err)
			require.NotNil(t, tx)
			require.Equal(t, guard.RequestHash, tx.TransactionHash)
			require.Equal(t, hex.EncodeToString(guard.Marshal()), tx.RawTransaction)
			require.Equal(t, stored, proposal.Marshal())
		}
		req.Sequence = activationSequence + 1
		proposal, tx, err := buildEthereumAccountProposal(ctx, req, activationSequence, signer, observer, cfg.Timelock)
		require.NoError(t, err)
		require.Nil(t, tx)
		account, err := ethereum.UnmarshalGnosisSafe(proposal.Marshal())
		require.NoError(t, err)
		require.EqualValues(t, ethereum.SafeVersionAtomic, account.Version)
		require.NotEqual(t, legacy.Address, account.Address)
		saved, err := ethereum.UnmarshalGnosisSafe(stored)
		require.NoError(t, err)
		require.EqualValues(t, ethereum.SafeVersionLegacy, saved.Version)
		require.Equal(t, legacy.Address, saved.Address)
		require.Equal(t, guard.RequestHash, saved.RequestHash)
		require.Empty(t, saved.SetupHash)
	}
}

func TestProcessEnableEVMAtomic(t *testing.T) {
	require := require.New(t)
	ctx := common.EnableTestEnvironment(t.Context())
	node, db := testBuildNode(ctx, require, t.TempDir())
	t.Cleanup(func() { require.NoError(node.store.Close()) })
	t.Cleanup(func() { require.NoError(db.Close()) })

	holder := testEthereumPublicKey(testEthereumKeyDummyHolder)

	// Invalid activation requests (wrong curve or non-empty extra) must fail without activating.
	for _, tc := range []struct {
		name  string
		curve byte
		extra []byte
	}{
		{"wrong curve", common.CurveSecp256k1ECDSAPolygon, nil},
		{"non-empty extra", common.CurveSecp256k1ECDSAEthereum, []byte{1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			badID := uuid.Must(uuid.NewV4()).String()
			out := testBuildObserverRequest(ctx, node, badID, holder, common.ActionObserverEnableEVMAtomic, tc.extra, tc.curve)
			testStep(ctx, require, node, out)

			req, err := node.store.ReadRequest(ctx, badID)
			require.NoError(err)
			require.NotNil(req)
			require.EqualValues(common.RequestStateFailed, req.State)

			seq, err := node.store.ReadEVMAtomicActivationSequence(ctx)
			require.NoError(err)
			require.Zero(seq)
		})
	}

	// First valid activation with a random request ID establishes the boundary;
	// subsequent retries or activations with new random IDs preserve it.
	testEnableEVMAtomic(ctx, require, node)
}

func testPrepareOfflineEthereumKeeper(t *testing.T) (context.Context, *Node, string, string) {
	t.Helper()
	require := require.New(t)
	ctx := common.EnableTestEnvironment(t.Context())
	node, db := testBuildNode(ctx, require, t.TempDir())
	t.Cleanup(func() { require.NoError(node.store.Close()) })
	t.Cleanup(func() { require.NoError(db.Close()) })

	for _, asset := range []*store.Asset{
		{
			AssetId:   common.SafeEthereumChainId,
			MixinId:   crypto.Sha256Hash([]byte(common.SafeEthereumChainId)).String(),
			AssetKey:  ethereum.EthereumEmptyAddress,
			Symbol:    "ETH",
			Name:      "Ether",
			Decimals:  ethereum.ValuePrecision,
			Chain:     common.SafeChainEthereum,
			CreatedAt: time.Now().UTC(),
		},
		{
			AssetId:   common.SafePolygonChainId,
			MixinId:   crypto.Sha256Hash([]byte(common.SafePolygonChainId)).String(),
			AssetKey:  ethereum.EthereumEmptyAddress,
			Symbol:    "POL",
			Name:      "Polygon",
			Decimals:  ethereum.ValuePrecision,
			Chain:     common.SafeChainPolygon,
			CreatedAt: time.Now().UTC(),
		},
	} {
		require.NoError(node.store.WriteAssetMeta(ctx, asset))
	}

	signerPub := testEthereumPublicKey(testEthereumKeyDummyHolder)
	observerPub := testEthereumPublicKey(testEthereumKeyObserver)
	keyTime := time.Now().UTC().Add(-2 * SafeKeyBackupMaturity)
	for _, key := range []struct {
		pub  string
		role byte
	}{
		{signerPub, common.RequestRoleSigner},
		{observerPub, common.RequestRoleObserver},
	} {
		req := &common.Request{
			Id:         uuid.Must(uuid.NewV4()).String(),
			MixinHash:  crypto.Sha256Hash([]byte(key.pub)),
			MixinIndex: 0,
			AssetId:    node.conf.ObserverAssetId,
			Amount:     decimal.NewFromInt(1),
			Role:       key.role,
			Action:     common.ActionObserverAddKey,
			Curve:      common.CurveSecp256k1ECDSAEthereum,
			Holder:     key.pub,
			State:      common.RequestStateInitial,
			CreatedAt:  keyTime,
			Sequence:   1,
			Output:     &mtg.Action{UnifiedOutput: mtg.UnifiedOutput{OutputId: uuid.Must(uuid.NewV4()).String()}},
		}
		require.NoError(node.store.WriteRequestIfNotExist(ctx, req))
		require.NoError(node.store.WriteKeyFromRequest(ctx, req, int(key.role), make([]byte, 32), common.RequestFlagNone))
	}
	testEthereumUpdateAccountPrice(ctx, require, node)
	return ctx, node, signerPub, observerPub
}

func TestEthereumDuplicateHolderProposalAcrossActivation(t *testing.T) {
	require := require.New(t)
	ctx, node, signerPub, observerPub := testPrepareOfflineEthereumKeeper(t)

	holder := testEthereumPublicKey(testEthereumAtomicKeyHolder)
	price := decimal.NewFromFloat(testAccountPriceAmount)

	// Propose legacy account before activation.
	legacyID := uuid.Must(uuid.NewV4()).String()
	out := testBuildHolderRequest(ctx, node, legacyID, holder, common.ActionEthereumSafeProposeAccount, testAccountPriceAssetId, testRecipient(), price)
	testStep(ctx, require, node, out)

	legacyProposal, err := node.store.ReadSafeProposal(ctx, legacyID)
	require.NoError(err)
	require.NotNil(legacyProposal)
	require.False(ethereum.IsAtomicSafe(legacyProposal.Extra))
	require.Equal(signerPub, legacyProposal.Signer)
	require.Equal(observerPub, legacyProposal.Observer)

	// Activate atomic deployment, then submit a second proposal for the same holder.
	testEnableEVMAtomic(ctx, require, node)
	dupID := uuid.Must(uuid.NewV4()).String()
	dupOut := testBuildHolderRequest(ctx, node, dupID, holder, common.ActionEthereumSafeProposeAccount, testAccountPriceAssetId, testRecipient(), price)
	testStep(ctx, require, node, dupOut)

	dupReq, err := node.store.ReadRequest(ctx, dupID)
	require.NoError(err)
	require.NotNil(dupReq)
	require.EqualValues(common.RequestStateFailed, dupReq.State)

	dupProposal, err := node.store.ReadSafeProposal(ctx, dupID)
	require.NoError(err)
	require.Nil(dupProposal)

	byHolder, err := node.store.ReadSafeProposalByHolder(ctx, holder)
	require.NoError(err)
	require.NotNil(byHolder)
	require.Equal(legacyID, byHolder.RequestId)
}

func TestApproveAtomicSafeOffline(t *testing.T) {
	require := require.New(t)
	ctx, node, signerPub, observerPub := testPrepareOfflineEthereumKeeper(t)
	testEnableEVMAtomic(ctx, require, node)

	holder := testEthereumPublicKey(testEthereumAtomicKeyHolder)
	proposalID := uuid.Must(uuid.NewV4()).String()
	price := decimal.NewFromFloat(testAccountPriceAmount)
	out := testBuildHolderRequest(ctx, node, proposalID, holder, common.ActionEthereumSafeProposeAccount, testAccountPriceAssetId, testRecipient(), price)
	testStep(ctx, require, node, out)

	sp, err := node.store.ReadSafeProposal(ctx, proposalID)
	require.NoError(err)
	require.NotNil(sp)
	require.True(ethereum.IsAtomicSafe(sp.Extra))
	require.Equal(signerPub, sp.Signer)
	require.Equal(observerPub, sp.Observer)

	guard, validExtra := testEthereumAtomicApprovalExtra(ctx, require, sp)

	// Invalid signature fails without creating a safe.
	badSig := testEthereumSignMessage(require, testEthereumKeyDummyHolder, guard.Message)
	badExtra := append(uuid.Must(uuid.FromString(sp.RequestId)).Bytes(), badSig...)
	badID := uuid.Must(uuid.NewV4()).String()
	badOut := testBuildObserverRequest(ctx, node, badID, sp.Holder, common.ActionEthereumSafeApproveAccount, badExtra, common.CurveSecp256k1ECDSAPolygon)
	testStep(ctx, require, node, badOut)
	badReq, err := node.store.ReadRequest(ctx, badID)
	require.NoError(err)
	require.EqualValues(common.RequestStateFailed, badReq.State)
	safe, err := node.store.ReadSafe(ctx, sp.Holder)
	require.NoError(err)
	require.Nil(safe)

	// Wrong curve fails without creating a safe.
	wrongCurveID := uuid.Must(uuid.NewV4()).String()
	wrongCurveOut := testBuildObserverRequest(ctx, node, wrongCurveID, sp.Holder, common.ActionEthereumSafeApproveAccount, validExtra, common.CurveSecp256k1ECDSAEthereum)
	testStep(ctx, require, node, wrongCurveOut)
	wrongCurveReq, err := node.store.ReadRequest(ctx, wrongCurveID)
	require.NoError(err)
	require.EqualValues(common.RequestStateFailed, wrongCurveReq.State)

	// Valid approval creates an approved Safe with nonce 0.
	approved := testEthereumAtomicApproveAccount(ctx, require, node, sp)
	require.EqualValues(SafeStateApproved, approved.State)
	require.Zero(approved.Nonce)

	// Duplicate approval after approval fails cleanly.
	dupID := uuid.Must(uuid.NewV4()).String()
	dupOut := testBuildObserverRequest(ctx, node, dupID, sp.Holder, common.ActionEthereumSafeApproveAccount, validExtra, common.CurveSecp256k1ECDSAPolygon)
	testStep(ctx, require, node, dupOut)
	dupReq, err := node.store.ReadRequest(ctx, dupID)
	require.NoError(err)
	require.EqualValues(common.RequestStateFailed, dupReq.State)
}
