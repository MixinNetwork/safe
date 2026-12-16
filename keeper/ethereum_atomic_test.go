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

func TestEthereumAtomicKeeper(t *testing.T) {
	require := require.New(t)
	t.Log("Preparing Keeper keys and Polygon account proposal")
	ctx, node, db, mpc, signers := testEthereumPrepareKeys(t)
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
	t.Logf("Checking or deploying Polygon Safe %s, timelock %s, Keeper nonce %d (timeout 3m)", safe.Address, safe.Timelock, safe.Nonce)
	err = ethereum.DeployAtomicSafe(ctx, rpc, deployer, safe.Holder, safe.Signer, safe.Observer, safe.Address, safe.Timelock, safe.Chain)
	require.NoError(err, "deploy Polygon Safe %s", safe.Address)
	t.Logf("Reading nonce of Polygon Safe %s", safe.Address)
	nonceCtx, cancelNonce := context.WithTimeout(ctx, 30*time.Second)
	defer cancelNonce()
	nonce, err := ethereum.FetchSafeNonce(nonceCtx, 137, rpc, safe.Address, 0)
	require.NoError(err, "read Polygon Safe nonce")
	require.Equal(safe.Nonce, nonce)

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
	testEthereumAtomicBroadcast(t, ctx, rpc, deployer, st, balance.BigBalance(), safe.Nonce)
}

func testEthereumAtomicBroadcast(t *testing.T, ctx context.Context, rpc, deployer string, st *ethereum.SafeTransaction, balance *big.Int, nonce int64) {
	t.Helper()
	require := require.New(t)
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()

	err := st.ValidTransaction(ctx, rpc)
	require.NoError(err, "simulate Safe transfer")
	etx, err := st.BuildTransaction(ctx, rpc, deployer)
	require.NoError(err)
	t.Logf("Broadcasting Polygon transaction %s", etx.Hash().Hex())
	receipt, err := ethereum.SendAndWaitMinedWithReceipt(ctx, rpc, etx)
	require.NoError(err, "broadcast Polygon transaction %s", etx.Hash().Hex())
	require.Equal(etx.Hash(), receipt.TxHash)
	require.NotNil(receipt.BlockNumber)
	require.True(receipt.BlockNumber.IsInt64())
	require.Positive(receipt.BlockNumber.Sign())

	// Read both values at the execution block, even if the RPC head has advanced.
	height := receipt.BlockNumber.Int64()
	chainBalance, err := ethereum.RPCGetAssetBalanceAtBlock(ctx, rpc, st.SafeAddress, ethereum.EthereumEmptyAddress, uint64(height))
	require.NoError(err)
	require.Equal(balance.String(), chainBalance.String())
	chainNonce, err := ethereum.FetchSafeNonce(ctx, st.ChainID, rpc, st.SafeAddress, height)
	require.NoError(err)
	require.Equal(nonce, chainNonce)
	t.Logf("Polygon Safe %s at block %d has %s POL and nonce %d", st.SafeAddress, height, ethereum.UnitAmount(chainBalance, ethereum.ValuePrecision), chainNonce)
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
	require.Positive(tx.BlockHeight, "deposit %s is not mined", txHash)

	height, err := ethereum.RPCGetBlockHeight(ctx, rpc)
	require.NoError(err)
	require.GreaterOrEqual(uint64(height), tx.BlockHeight)
	confirmations := uint64(height) - tx.BlockHeight + 1
	require.True(ethereum.CheckFinalization(confirmations, safe.Chain), "deposit %s has only %d confirmations", txHash, confirmations)
	block, err := ethereum.RPCGetBlockByHeight(ctx, rpc, height)
	require.NoError(err)
	testEthereumUpdateNetworkStatus(ctx, require, node, int(height), strings.TrimPrefix(block.Hash, "0x"))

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
		setup, err := ethereum.BuildAtomicSetup(req.Holder, signer, observer, req.Id, cfg.Timelock, chain)
		require.NoError(t, err)
		account, err := ethereum.UnmarshalGnosisSafe(setup.Account().Marshal())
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
