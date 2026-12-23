package observer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strconv"
	"time"

	"github.com/MixinNetwork/bot-api-go-client/v4"
	"github.com/MixinNetwork/mixin/logger"
	"github.com/MixinNetwork/safe/apps/bitcoin"
	"github.com/MixinNetwork/safe/apps/ethereum"
	m "github.com/MixinNetwork/safe/apps/mixin"
	"github.com/MixinNetwork/safe/common"
	"github.com/MixinNetwork/safe/common/abi"
	"github.com/MixinNetwork/safe/keeper/store"
	"github.com/MixinNetwork/safe/mtg"
	"github.com/fox-one/mixin-sdk-go/v3"
	"github.com/gofrs/uuid/v5"
	"github.com/shopspring/decimal"
)

const (
	snapshotsCheckpointKey  = "snapshots-checkpoint"
	evmAtomicDeployKey      = "evm-atomic-deploy-at"
	depositNetworkInfoDelay = 3 * time.Minute
)

type Node struct {
	conf              *Configuration
	aesKey            [32]byte
	keeper            *mtg.Configuration
	mixin             *mixin.Client
	wallet            *common.MixinWallet
	keeperStore       *store.SQLite3Store
	store             *SQLite3Store
	evmAtomicDeployAt time.Time
}

func NewNode(db *SQLite3Store, kd *store.SQLite3Store, conf *Configuration, keeper *mtg.Configuration, mixin *mixin.Client, wallet *common.MixinWallet) *Node {
	err := conf.Validate()
	if err != nil {
		panic(err)
	}
	node := &Node{
		conf:        conf,
		keeper:      keeper,
		store:       db,
		keeperStore: kd,
		mixin:       mixin,
		wallet:      wallet,
	}
	node.aesKey = common.ECDHEd25519(conf.PrivateKey, conf.KeeperPublicKey)
	abi.InitFactoryContractAddress(conf.PolygonFactoryAddress)
	// HTTP can start before Boot, so the cutoff must be set before publishing the node.
	err = node.initEVMAtomicDeployAt(context.Background())
	if err != nil {
		panic(fmt.Errorf("initialize EVM atomic deployment time: %w", err))
	}
	return node
}

func (node *Node) initEVMAtomicDeployAt(ctx context.Context) error {
	value, err := node.store.ReadProperty(ctx, evmAtomicDeployKey)
	if err != nil {
		return err
	}

	at := time.Now().UTC()
	if value == "" {
		err = node.store.WriteProperty(ctx, evmAtomicDeployKey, at.Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
	} else {
		at, err = time.Parse(time.RFC3339Nano, value)
		if err != nil || at.IsZero() {
			return fmt.Errorf("invalid %s: %q", evmAtomicDeployKey, value)
		}
	}
	node.evmAtomicDeployAt = at
	return nil
}

func (node *Node) Boot(ctx context.Context) {
	for _, chain := range []byte{common.SafeChainEthereum, common.SafeChainPolygon} {
		rpc, _, _ := node.ethereumParams(chain)
		err := ethereum.VerifyMultiSendCallOnly(ctx, rpc, chain)
		if err != nil {
			panic(fmt.Errorf("MultiSendCallOnly check failed on EVM chain %d: %w", ethereum.GetEvmChainID(int64(chain)), err))
		}
	}
	for _, chain := range []byte{
		common.SafeChainBitcoin,
		common.SafeChainLitecoin,
		common.SafeChainPolygon,
		common.SafeChainEthereum,
	} {
		err := node.sendPriceInfo(ctx, chain)
		if err != nil {
			panic(err)
		}

		go node.pendingDepositsLoop(ctx, chain)
		switch chain {
		case common.SafeChainBitcoin, common.SafeChainLitecoin:
			go node.bitcoinNetworkInfoLoop(ctx, chain)
			go node.bitcoinRPCBlocksLoop(ctx, chain)
			go node.bitcoinDepositConfirmLoop(ctx, chain)
			go node.bitcoinTransactionApprovalLoop(ctx, chain)
			go node.bitcoinTransactionSpendLoop(ctx, chain)
		case common.SafeChainPolygon, common.SafeChainEthereum:
			go node.ethereumNetworkInfoLoop(ctx, chain)
			go node.ethereumRPCBlocksLoop(ctx, chain)
			go node.ethereumDepositConfirmLoop(ctx, chain)
			go node.ethereumTransactionApprovalLoop(ctx, chain)
			go node.ethereumTransactionSpendLoop(ctx, chain)
		}
	}
	go node.safeKeyLoop(ctx, common.SafeChainBitcoin)
	go node.safeKeyLoop(ctx, common.SafeChainEthereum)
	go node.sendAccountApprovals(ctx)
	node.snapshotsLoop(ctx)
}

func (node *Node) sendPriceInfo(ctx context.Context, chain byte) error {
	var chainId string
	var params ChainParams
	switch chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		_, chainId, params = node.bitcoinParams(chain)
	case common.SafeChainPolygon, common.SafeChainEthereum:
		_, chainId, params = node.ethereumParams(chain)
	default:
		panic(chain)
	}
	asset, err := node.fetchAssetMeta(ctx, params.OperationPriceAssetId)
	if err != nil {
		return err
	}
	amount := decimal.RequireFromString(params.OperationPriceAmount)
	minimum := decimal.RequireFromString(params.TransactionMinimum)
	logger.Printf("node.sendPriceInfo(%d, %s, %s, %s)", chain, asset.AssetId, amount, minimum)
	amount = amount.Mul(decimal.New(1, 8))
	if amount.Sign() <= 0 || !amount.IsInteger() || !amount.BigInt().IsInt64() {
		panic(params.OperationPriceAmount)
	}
	minimum = minimum.Mul(decimal.New(1, 8))
	if minimum.Sign() <= 0 || !minimum.IsInteger() || !minimum.BigInt().IsInt64() {
		panic(params.TransactionMinimum)
	}
	if minimum.IntPart() < 10000 {
		panic(params.TransactionMinimum)
	}
	dummy := node.bitcoinDummyHolder()
	id := common.UniqueId("ActionObserverSetOperationParams", dummy)
	id = common.UniqueId(id, chainId)
	id = common.UniqueId(id, asset.AssetId)
	id = common.UniqueId(id, amount.String())
	id = common.UniqueId(id, minimum.String())
	extra := []byte{chain}
	extra = append(extra, uuid.Must(uuid.FromString(asset.AssetId)).Bytes()...)
	extra = binary.BigEndian.AppendUint64(extra, uint64(amount.IntPart()))
	extra = binary.BigEndian.AppendUint64(extra, uint64(minimum.IntPart()))
	return node.sendKeeperResponse(ctx, dummy, common.ActionObserverSetOperationParams, chain, id, extra)
}

func (node *Node) saveAccountApprovalSignature(ctx context.Context, addr, sig string) error {
	if !common.CheckTestEnvironment(ctx) { // FIXME remove this and do better test
		safe, err := node.keeperStore.ReadSafeByAddress(ctx, addr)
		if err != nil || (safe != nil && safe.State == common.RequestStateDone) {
			return err
		}
	}
	return node.store.SaveAccountApprovalSignature(ctx, addr, sig)
}

func (node *Node) sendAccountApprovals(ctx context.Context) {
	for {
		as, err := node.store.ListProposedAccountsWithSig(ctx)
		if err != nil {
			panic(err)
		}
		for _, account := range as {
			if time.Since(account.ApprovedAt.Time) < 30*time.Minute {
				continue
			}

			sp, err := node.keeperStore.ReadSafeProposalByAddress(ctx, account.Address)
			if err != nil {
				panic(err)
			}
			rid := uuid.Must(uuid.FromString(sp.RequestId))

			var extra []byte
			var action byte
			var assetId string
			switch sp.Chain {
			case common.SafeChainBitcoin, common.SafeChainLitecoin:
				_, assetId, _ = node.bitcoinParams(sp.Chain)
				sig, err := base64.RawURLEncoding.DecodeString(account.Signature.String)
				if err != nil {
					panic(err)
				}
				action = common.ActionBitcoinSafeApproveAccount
				extra = append(rid.Bytes(), sig...)
			case common.SafeChainPolygon, common.SafeChainEthereum:
				if !node.canApproveEthereumProposal(sp) {
					continue
				}
				_, assetId, _ = node.ethereumParams(sp.Chain)
				sig, err := hex.DecodeString(account.Signature.String)
				if err != nil {
					panic(err)
				}
				action = common.ActionEthereumSafeApproveAccount
				extra = append(rid.Bytes(), sig...)
			default:
				panic(sp.Chain)
			}
			asset, err := node.store.ReadAssetMeta(ctx, assetId)
			if err != nil || asset == nil {
				panic(err)
			}
			bonded, err := node.checkOrDeployKeeperBond(ctx, sp.Chain, assetId, "", sp.Holder, sp.Address)
			if err != nil {
				panic(fmt.Errorf("node.checkOrDeployKeeperBond(%s) => %v", sp.Holder, err))
			} else if !bonded {
				continue
			}

			t := account.CreatedAt
			if account.ApprovedAt.Valid {
				t = account.ApprovedAt.Time
			}
			id := common.UniqueId(account.Address, account.Signature.String)
			id = common.UniqueId(id, t.String())
			logger.Printf("node.sendAccountApprovals(%d, %s, %s, %x)", sp.Chain, sp.Holder, id, extra)
			err = node.sendKeeperResponse(ctx, sp.Holder, byte(action), sp.Chain, id, extra)
			if err != nil {
				panic(err)
			}
			err = node.store.MarkAccountApproved(ctx, sp.Address)
			if err != nil {
				panic(err)
			}
		}
		time.Sleep(5 * time.Second)
	}
}

func (node *Node) snapshotsLoop(ctx context.Context) {
	for {
		offset, err := node.readSnapshotsCheckpoint(ctx)
		if err != nil {
			panic(err)
		}
		snapshots, err := node.mixin.ReadSafeSnapshots(ctx, "", offset, "ASC", 500)
		if err != nil {
			logger.Printf("mixin.ReadSafeSnapshots(%s) => %v", offset, err)
			time.Sleep(1 * time.Second)
			continue
		}

		for _, s := range snapshots {
			err := node.handleSnapshot(ctx, s)
			if err != nil {
				panic(err)
			}
			offset = s.CreatedAt
		}

		err = node.writeSnapshotsCheckpoint(ctx, offset)
		if err != nil {
			panic(err)
		}
		if len(snapshots) < 500 {
			time.Sleep(1 * time.Second)
		}
	}
}

func (node *Node) handleSnapshot(ctx context.Context, s *mixin.SafeSnapshot) error {
	logger.Verbosef("node.handleSnapshot(%v)", s)
	if s.Amount.Sign() < 0 {
		return nil
	}
	memo, err := hex.DecodeString(s.Memo)
	if err != nil {
		panic(s.Memo) // memo is always hex from api
	}

	tx, err := m.RPCGetTransaction(ctx, node.conf.MixinRPC, s.TransactionHash.String())
	if err != nil {
		return err
	}
	if tx.Extra != s.Memo {
		panic(s.TransactionHash.String())
	}
	s.Memo = string(memo)

	handled, err := node.handleTransactionApprovalPayment(ctx, s)
	logger.Printf("node.handleTransactionApprovalPayment(%v) => %t %v", s, handled, err)
	if err != nil || handled {
		return err
	}

	handled, err = node.handleCustomObserverKeyRegistration(ctx, s)
	logger.Printf("node.handleCustomObserverKeyRegistration(%v) => %t %v", s, handled, err)
	if err != nil || handled {
		return err
	}

	_, err = node.handleKeeperResponse(ctx, s)
	return err
}

func (node *Node) handleCustomObserverKeyRegistration(ctx context.Context, s *mixin.SafeSnapshot) (bool, error) {
	if s.AssetID != node.conf.CustomKeyPriceAssetId {
		return false, nil
	}
	extra, _ := base64.RawURLEncoding.DecodeString(s.Memo)
	if len(extra) != 66 {
		return false, nil
	}

	switch extra[0] {
	case common.CurveSecp256k1ECDSABitcoin:
	case common.CurveSecp256k1ECDSAEthereum:
	default:
		return false, nil
	}

	if s.Amount.Cmp(decimal.RequireFromString(node.conf.CustomKeyPriceAmount)) < 0 {
		return true, nil
	}

	observer := hex.EncodeToString(extra[1:34])
	key, err := node.keeperStore.ReadKey(ctx, observer)
	if err != nil {
		return false, err
	} else if key != nil {
		return true, nil
	}

	chainCode := extra[34:66]
	err = bitcoin.CheckDerivation(observer, chainCode, 1000)
	logger.Printf("bitcoin.CheckDerivation(%s, %x) => %v", observer, chainCode, err)
	if err != nil {
		return true, nil
	}

	chain := common.SafeCurveChain(extra[0])
	id := common.UniqueId(observer, observer)
	extra = append([]byte{common.RequestRoleObserver}, chainCode...)
	extra = append(extra, common.RequestFlagCustomObserverKey)
	err = node.sendKeeperResponse(ctx, observer, common.ActionObserverAddKey, chain, id, extra)
	if err != nil {
		return false, err
	}
	return true, nil
}

func (node *Node) handleTransactionApprovalPayment(ctx context.Context, s *mixin.SafeSnapshot) (bool, error) {
	approval, err := node.store.ReadTransactionApproval(ctx, s.Memo)
	if err != nil || approval == nil {
		return false, err
	}
	params, err := node.keeperStore.ReadLatestOperationParams(ctx, approval.Chain, s.CreatedAt)
	if err != nil || params == nil {
		return false, err
	}
	if s.AssetID != params.OperationPriceAsset {
		return false, nil
	}
	if s.Amount.Cmp(params.OperationPriceAmount) < 0 {
		return true, nil
	}
	return true, node.holderPayTransactionApproval(ctx, approval.Chain, s.Memo)
}

// Keeper returns the original payment even if the fee or its asset changed before approval.
func (node *Node) checkAccountApprovalPayment(ctx context.Context, op *common.Operation, s *mixin.SafeSnapshot, data []byte) (bool, error) {
	chain := common.SafeCurveChain(op.Curve)
	var proposalAction byte
	switch chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		if op.Type != common.ActionBitcoinSafeApproveAccount {
			return false, nil
		}
		proposalAction = common.ActionBitcoinSafeProposeAccount
	case common.SafeChainEthereum, common.SafeChainPolygon:
		if op.Type != common.ActionEthereumSafeApproveAccount {
			return false, nil
		}
		proposalAction = common.ActionEthereumSafeProposeAccount
	}
	address, err := parseAddressFromExtra(chain, data)
	if err != nil {
		return false, err
	}
	sp, err := node.keeperStore.ReadSafeProposalByAddress(ctx, address)
	if err != nil {
		return false, err
	}
	if sp == nil {
		return false, fmt.Errorf("missing proposal for %s", address)
	}
	if sp.Chain != chain || !bytes.Equal(sp.Extra, data) {
		return false, nil
	}
	req, err := node.keeperStore.ReadRequest(ctx, sp.RequestId)
	if err != nil {
		return false, err
	}
	if req == nil {
		return false, fmt.Errorf("missing account proposal request %s", sp.RequestId)
	}
	return req.Action == proposalAction && req.Curve == op.Curve && req.Holder == sp.Holder &&
		s.AssetID == req.AssetId && s.Amount.Equal(req.Amount), nil
}

func (node *Node) handleKeeperResponse(ctx context.Context, s *mixin.SafeSnapshot) (bool, error) {
	_, m := mtg.DecodeMixinExtraBase64(s.Memo)
	logger.Printf("node.handleKeeperResponse(%v) => %v", s, m)
	if m == nil {
		return false, nil
	}
	b := common.AESDecrypt(node.aesKey[:], []byte(m))
	op, err := common.DecodeOperation(b)
	logger.Printf("common.DecodeOperation(%x) => %v %v", b, op, err)
	if err != nil || len(op.Extra) != 16 {
		return false, err
	}
	chain := common.SafeCurveChain(op.Curve)
	accountApproval := op.Type == common.ActionBitcoinSafeApproveAccount || op.Type == common.ActionEthereumSafeApproveAccount
	if !accountApproval {
		if s.AssetID != node.conf.AssetId || s.Amount.Cmp(decimal.NewFromInt(1)) < 0 {
			return false, nil
		}
		params, err := node.keeperStore.ReadLatestOperationParams(ctx, chain, s.CreatedAt)
		if err != nil || params == nil {
			return false, err
		}
	}

	rid := uuid.Must(uuid.FromBytes(op.Extra)).String()
	tx, err := common.SafeReadTransactionRequestUntilSufficient(ctx, node.mixin, rid)
	if err != nil {
		return false, err
	}
	if tx == nil {
		return false, fmt.Errorf("missing keeper storage transaction %s", rid)
	}
	// FIXME should check transaction references and read kernel storage transaction
	data, _ := hex.DecodeString(tx.Extra)
	data, err = common.Base91Decode(string(data))
	if err != nil || len(data) < 32 {
		panic(fmt.Errorf("common.Base91Decode(%s) => %d %v", m, len(data), err))
	}
	if op.Type == common.ActionEthereumSafeProposeAccount || op.Type == common.ActionEthereumSafeApproveAccount {
		// Replayed responses with the old account encoding must not restart setup.
		_, err = ethereum.UnmarshalGnosisSafe(data)
		if err != nil {
			return true, nil
		}
	}
	if accountApproval {
		valid, err := node.checkAccountApprovalPayment(ctx, op, s, data)
		if err != nil || !valid {
			return false, err
		}
	}

	switch op.Type {
	case common.ActionBitcoinSafeProposeTransaction, common.ActionEthereumSafeProposeTransaction:
		return true, node.keeperSaveTransactionProposal(ctx, chain, data, s.CreatedAt)
	case common.ActionBitcoinSafeApproveTransaction:
		return true, node.keeperCombineBitcoinTransactionSignatures(ctx, data)
	case common.ActionEthereumSafeApproveTransaction:
		return true, node.keeperVerifyEthereumTransactionSignatures(ctx, data)
	case common.ActionBitcoinSafeProposeAccount, common.ActionEthereumSafeProposeAccount:
		return true, node.keeperSaveAccountProposal(ctx, chain, data, s.CreatedAt)
	case common.ActionBitcoinSafeApproveAccount:
		return true, node.deployBitcoinSafeBond(ctx, data)
	case common.ActionEthereumSafeApproveAccount:
		return true, node.deployEthereumGnosisSafeAccount(ctx, data)
	}
	return true, nil
}

func (node *Node) readSnapshotsCheckpoint(ctx context.Context) (time.Time, error) {
	val, err := node.store.ReadProperty(ctx, snapshotsCheckpointKey)
	if err != nil || val == "" {
		return time.Unix(0, node.conf.Timestamp), err
	}
	return time.Parse(time.RFC3339Nano, val)
}

func (node *Node) writeSnapshotsCheckpoint(ctx context.Context, offset time.Time) error {
	return node.store.WriteProperty(ctx, snapshotsCheckpointKey, offset.Format(time.RFC3339Nano))
}

func (node *Node) readDepositCheckpoint(ctx context.Context, chain byte) (int64, error) {
	key := depositCheckpointKey(chain)
	min := depositCheckpointDefault(chain)
	ckt, err := node.store.ReadProperty(ctx, key)
	if err != nil || ckt == "" {
		return min, err
	}
	checkpoint, err := strconv.ParseInt(ckt, 10, 64)
	if err != nil {
		panic(ckt)
	}
	if checkpoint < min {
		checkpoint = min
	}
	return checkpoint, nil
}

func (node *Node) getStuckTxHash(ctx context.Context, hash string) string {
	tx, err := node.keeperStore.ReadTransaction(ctx, hash)
	if err != nil {
		panic(err)
	}
	txReq, err := node.keeperStore.ReadRequest(ctx, tx.RequestId)
	if err != nil {
		panic(err)
	}
	// Only transaction proposals can encode a cancellation flag.
	if txReq.Action != common.ActionEthereumSafeProposeTransaction {
		return ""
	}
	extra := txReq.ExtraBytes()
	flag, extra := extra[0], extra[1:]
	if flag != common.FlagProposeCancelTransaction {
		return ""
	}
	tx, err = node.keeperStore.ReadTransactionByRequestId(ctx, uuid.Must(uuid.FromBytes(extra[:16])).String())
	if err != nil {
		panic(err)
	}
	approval, err := node.store.ReadTransactionApproval(ctx, tx.TransactionHash)
	if err != nil || approval == nil || !node.isTxStuck(ctx, approval) {
		panic(fmt.Errorf("store.ReadTransactionApproval(%s) => %v %v", tx.TransactionHash, approval, err))
	}
	return approval.TransactionHash
}

func (node *Node) GetKeepers() []string {
	ms := make([]string, len(node.keeper.Genesis.Members))
	copy(ms, node.keeper.Genesis.Members)
	sort.Strings(ms)
	return ms
}

func (node *Node) safeUser() bot.SafeUser {
	return bot.SafeUser{
		UserId:            node.conf.App.AppId,
		SessionId:         node.conf.App.SessionId,
		ServerPublicKey:   node.conf.App.ServerPublicKey,
		SessionPrivateKey: node.conf.App.SessionPrivateKey,
		SpendPrivateKey:   node.conf.App.SpendPrivateKey,
		IsSpendPrivateSum: node.conf.App.IsSpendKeyCanonical,
	}
}

func depositCheckpointDefault(chain byte) int64 {
	switch chain {
	case common.SafeChainBitcoin:
		return 802220
	case common.SafeChainLitecoin:
		return 2523300
	case common.SafeChainPolygon:
		return 52950000
	case common.SafeChainEthereum:
		return 19175473
	default:
		panic(chain)
	}
}

func depositCheckpointKey(chain byte) string {
	switch chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		return fmt.Sprintf("bitcoin-deposit-checkpoint-%d", chain)
	case common.SafeChainEthereum, common.SafeChainPolygon:
		return fmt.Sprintf("ethereum-deposit-checkpoint-%d", chain)
	default:
		panic(chain)
	}
}

func (node *Node) safeTraceId(params ...string) string {
	traceId := common.UniqueId(node.conf.PrivateKey, node.conf.PrivateKey)
	for _, id := range params {
		traceId = common.UniqueId(traceId, id)
	}
	return traceId
}

func (node *Node) getChainFinalizationDelay(chain byte) int64 {
	switch chain {
	case common.SafeChainBitcoin:
		return 3
	case common.SafeChainLitecoin:
		return 6
	case common.SafeChainEthereum:
		return 32
	case common.SafeChainPolygon:
		return 512
	default:
		panic(chain)
	}
}

func (node *Node) getChainBlockBatch(chain byte) int64 {
	switch chain {
	case common.SafeChainBitcoin:
		return 2
	case common.SafeChainLitecoin:
		return 4
	case common.SafeChainEthereum:
		return 8
	case common.SafeChainPolygon:
		return 32
	default:
		panic(chain)
	}
}
