package observer

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"time"

	"github.com/MixinNetwork/mixin/crypto"
	"github.com/MixinNetwork/mixin/logger"
	"github.com/MixinNetwork/safe/apps/bitcoin"
	"github.com/MixinNetwork/safe/apps/ethereum"
	"github.com/MixinNetwork/safe/common"
	"github.com/MixinNetwork/safe/keeper/store"
	gc "github.com/ethereum/go-ethereum/common"
	"github.com/gofrs/uuid/v5"
)

func getSafeStatus(safe *store.Safe, account *Account) string {
	if safe == nil {
		return "proposed"
	}
	switch safe.State {
	case common.RequestStateFailed:
		return "failed"
	case common.RequestStatePending:
		return "pending"
	}
	// Keeper approval can precede confirmation of the atomic deployment.
	switch safe.Chain {
	case common.SafeChainEthereum, common.SafeChainPolygon:
		if ethereum.IsAtomicSafe(safe.Extra) && (account == nil || !account.DeployedAt.Valid) {
			return "pending"
		}
	}
	return "approved"
}

func parseAddressFromExtra(chain byte, extra []byte) (string, error) {
	switch chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		wsa, err := bitcoin.UnmarshalWitnessScriptAccount(extra)
		if err != nil {
			return "", err
		}
		return wsa.Address, nil
	case common.SafeChainEthereum, common.SafeChainPolygon:
		gs, err := ethereum.UnmarshalGnosisSafe(extra)
		if err != nil {
			return "", err
		}
		return gs.Address, nil
	default:
		panic(chain)
	}
}

func (node *Node) keeperSaveAccountProposal(ctx context.Context, chain byte, extra []byte, createdAt time.Time) error {
	logger.Printf("node.keeperSaveAccountProposal(%d, %x, %s)", chain, extra, createdAt)
	address, err := parseAddressFromExtra(chain, extra)
	if err != nil {
		return err
	}
	sp, err := node.keeperStore.ReadSafeProposalByAddress(ctx, address)
	if err != nil {
		return err
	}
	if sp == nil {
		return fmt.Errorf("missing proposal for %s", address)
	}
	if sp.Chain != chain {
		return fmt.Errorf("inconsistent chain between SafeProposal and keeper response: %d, %d", sp.Chain, chain)
	}

	chainId := common.SafeChainAssetId(chain)
	_, err = node.checkOrDeployKeeperBond(ctx, chain, chainId, "", sp.Holder, sp.Address)
	logger.Printf("node.checkOrDeployKeeperBond(%s, %s) => %v", chainId, sp.Holder, err)
	if err != nil {
		return err
	}
	return node.store.WriteAccountProposalIfNotExists(ctx, sp.Address, createdAt)
}

func (node *Node) keeperSaveTransactionProposal(ctx context.Context, chain byte, extra []byte, createdAt time.Time) error {
	logger.Printf("node.keeperSaveTransactionProposal(%x, %s)", extra, createdAt)
	var txHash string
	switch chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		psbt, _ := bitcoin.UnmarshalPartiallySignedTransaction(extra)
		txHash = psbt.UnsignedTx.TxHash().String()
	case common.SafeChainEthereum, common.SafeChainPolygon:
		t, _ := ethereum.UnmarshalSafeTransaction(extra)
		txHash = t.RequestHash
	}
	tx, err := node.keeperStore.ReadTransaction(ctx, txHash)
	if err != nil {
		return err
	}
	safe, err := node.keeperStore.ReadSafe(ctx, tx.Holder)
	if err != nil {
		return err
	}
	approval := &Transaction{
		TransactionHash: txHash,
		RawTransaction:  hex.EncodeToString(extra),
		Chain:           safe.Chain,
		Holder:          tx.Holder,
		Signer:          safe.Signer,
		State:           common.RequestStateInitial,
		CreatedAt:       createdAt,
		UpdatedAt:       createdAt,
	}
	return node.store.WriteTransactionApprovalIfNotExists(ctx, approval)
}

func (node *Node) httpApproveSafeAccount(ctx context.Context, addr, signature string) error {
	logger.Printf("node.httpApproveSafeAccount(%s, %s)", addr, signature)
	proposed, err := node.store.CheckAccountProposed(ctx, addr)
	if err != nil || !proposed {
		return err
	}
	sp, err := node.keeperStore.ReadSafeProposalByAddress(ctx, addr)
	if err != nil {
		return err
	}

	var sig []byte
	switch sp.Chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		sig, err = base64.RawURLEncoding.DecodeString(signature)
		if err != nil {
			return err
		}
		ms := fmt.Sprintf("APPROVE:%s:%s", sp.RequestId, sp.Address)
		hash := bitcoin.HashMessageForSignature(ms, sp.Chain)
		err = bitcoin.VerifySignatureDER(sp.Holder, hash, sig)
		logger.Printf("bitcoin.VerifySignatureDER(%v) => %v", sp, err)
		if err != nil {
			return err
		}
	case common.SafeChainPolygon, common.SafeChainEthereum:
		sig, err = hex.DecodeString(signature)
		if err != nil {
			return err
		}
		if ethereum.IsAtomicSafe(sp.Extra) {
			err = ethereum.VerifyAtomicApproval(ctx, sp.Holder, sp.Observer, sp.RequestId, sp.Address, sp.Timelock, sp.Chain, sig)
			if err != nil {
				return err
			}
			break
		}
		gs, err := ethereum.UnmarshalGnosisSafe(sp.Extra)
		logger.Printf("ethereum.UnmarshalGnosisSafe(%s) => %v %v", hex.EncodeToString(sp.Extra), gs, err)
		if err != nil {
			return err
		}
		tx, err := node.keeperStore.ReadTransaction(ctx, gs.RequestHash)
		logger.Printf("keeperStore.ReadTransaction(%s) => %v %v", gs.RequestHash, tx, err)
		if err != nil {
			return err
		}
		raw, err := hex.DecodeString(tx.RawTransaction)
		if err != nil {
			return err
		}
		st, err := ethereum.UnmarshalSafeTransaction(raw)
		logger.Printf("ethereum.UnmarshalSafeTransaction(%s) => %v %v", tx.RawTransaction, st, err)
		if err != nil {
			return err
		}
		if h := st.GetRequestHash(sp.RequestId); h != tx.TransactionHash {
			return fmt.Errorf("inconsistent safe tx hash: %s, %s", h, tx.TransactionHash)
		}
		err = ethereum.VerifyMessageSignature(sp.Holder, st.Message, sig, true)
		logger.Printf("ethereum.VerifyMessageSignature(%s %s %s) => %v", sp.Holder, hex.EncodeToString(st.Message), hex.EncodeToString(sig), err)
		if err != nil {
			return err
		}
	default:
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}
	return node.saveAccountApprovalSignature(ctx, sp.Address, signature)
}

func (node *Node) httpCreateSafeAccountRecoveryRequest(ctx context.Context, addr, raw, hash string) error {
	logger.Printf("node.httpCreateAccountRecoveryRequest(%s, %s, %s)", addr, raw, hash)
	if hash == "" || raw == "" {
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}
	safe, err := node.keeperStore.ReadSafeByAddress(ctx, addr)
	if err != nil {
		return err
	}
	if safe == nil || safe.State != common.RequestStateDone {
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}

	switch safe.Chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		return node.httpCreateBitcoinAccountRecoveryRequest(ctx, safe, raw, hash)
	case common.SafeChainPolygon, common.SafeChainEthereum:
		return node.httpCreateEthereumAccountRecoveryRequest(ctx, safe, raw, hash)
	default:
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}
}

func (node *Node) httpSignAccountRecoveryRequest(ctx context.Context, addr, raw, hash string) error {
	logger.Printf("node.httpSignAccountRecoveryRequest(%s, %s, %s)", addr, raw, hash)
	safe, err := node.keeperStore.ReadSafeByAddress(ctx, addr)
	if err != nil {
		return err
	}
	if safe == nil || safe.State != common.RequestStateDone {
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}

	r, err := node.store.ReadRecovery(ctx, safe.Address, hash)
	if err != nil {
		return err
	}
	if r == nil || r.State != common.RequestStateInitial {
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}
	if r.TransactionHash != hash {
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}

	switch safe.Chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		return node.httpSignBitcoinAccountRecoveryRequest(ctx, safe, raw, hash)
	case common.SafeChainPolygon, common.SafeChainEthereum:
		return node.httpSignEthereumAccountRecoveryRequest(ctx, safe, raw, hash)
	default:
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}
}

func (node *Node) httpCloseAccountRecoveryRequest(ctx context.Context, addr, id, sig, hash string) error {
	logger.Printf("node.httpCloseAccountRecoveryRequest(%s, %s, %v)", addr, sig, hash)
	safe, err := node.keeperStore.ReadSafeByAddress(ctx, addr)
	if err != nil {
		return err
	}
	if safe == nil || safe.State != common.RequestStateDone {
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}

	r, err := node.store.ReadRecovery(ctx, safe.Address, hash)
	if err != nil {
		return err
	}
	if r == nil || r.State != common.RequestStateInitial {
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}
	if r.TransactionHash != hash {
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}

	switch safe.Chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		return node.httpCloseBitcoinAccountRecoveryRequest(ctx, r, id, hash, sig)
	case common.SafeChainPolygon, common.SafeChainEthereum:
		return node.httpCloseEthereumAccountRecoveryRequest(ctx, r, id, hash, sig)
	default:
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}
}

func (node *Node) httpApproveSafeTransaction(ctx context.Context, chain byte, raw string) error {
	switch chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		return node.httpApproveBitcoinTransaction(ctx, raw)
	case common.SafeChainPolygon, common.SafeChainEthereum:
		return node.httpApproveEthereumTransaction(ctx, raw)
	default:
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}
}

func (node *Node) httpRevokeSafeTransaction(ctx context.Context, chain byte, hash, sig string) error {
	switch chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		return node.httpRevokeBitcoinTransaction(ctx, hash, sig)
	case common.SafeChainPolygon, common.SafeChainEthereum:
		return node.httpRevokeEthereumTransaction(ctx, hash, sig)
	default:
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}
}

func (node *Node) httpCreateSafeInheritanceTransaction(ctx context.Context, safe *store.Safe, hash, raw string) (*Transaction, error) {
	count, err := node.store.CountUnfinishedTransactionApprovalsForHolder(ctx, safe.Holder)
	if err != nil {
		return nil, err
	}
	if count > 0 {
		return nil, fmt.Errorf("unfinished tx existed: %s %d", safe.Holder, count)
	}
	lock, err := node.keeperStore.ReadActiveInheritanceLockByHolder(ctx, safe.Holder)
	if err != nil || lock == nil {
		return nil, fmt.Errorf("store.ReadActiveInheritanceLockByHolder(%s) => %v %v", safe.Holder, lock, err)
	}
	if lock.State != common.RequestStateDone {
		return nil, fmt.Errorf("invalid inheritance lock state: %s %s %d", safe.Holder, lock.LockId, lock.State)
	}

	switch safe.Chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		return node.httpCreateBitcoinInheritanceTransaction(ctx, safe, lock, hash, raw)
	case common.SafeChainPolygon, common.SafeChainEthereum:
		return node.httpCreateEthereumInheritanceTransaction(ctx, safe, lock, hash, raw)
	default:
		return nil, fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}
}

func (node *Node) holderPayTransactionApproval(ctx context.Context, chain byte, hash string) error {
	logger.Printf("node.holderPayTransactionApproval(%s)", hash)
	approval, err := node.store.ReadTransactionApproval(ctx, hash)
	logger.Printf("store.ReadTransactionApproval(%s) => %v %v", hash, approval, err)
	if err != nil || approval == nil {
		return err
	}
	if approval.State != common.RequestStateInitial {
		return nil
	}
	safe, err := node.keeperStore.ReadSafe(ctx, approval.Holder)
	logger.Printf("store.ReadSafe(%s) => %v %v", approval.Holder, safe, err)
	if err != nil {
		return err
	}
	var signedByHolder, signedByObserver bool
	switch chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		signedByHolder = bitcoin.CheckTransactionPartiallySignedBy(approval.RawTransaction, safe.Holder)
		opk, err := node.deriveBIP32WithKeeperPath(ctx, safe.Observer, safe.Path)
		if err != nil {
			panic(err)
		}
		signedByObserver = bitcoin.CheckTransactionPartiallySignedBy(approval.RawTransaction, opk)
	case common.SafeChainPolygon, common.SafeChainEthereum:
		signedByHolder = ethereum.CheckTransactionPartiallySignedBy(approval.RawTransaction, safe.Holder)
		signedByObserver = ethereum.CheckTransactionPartiallySignedBy(approval.RawTransaction, safe.Observer)
	}
	if !signedByHolder && !signedByObserver {
		return nil
	}
	return node.store.MarkTransactionApprovalPaid(ctx, hash)
}

func (deposit *Deposit) encodeKeeperExtra(decimals int32) []byte {
	txHash := strings.TrimPrefix(deposit.TransactionHash, "0x")
	hash, err := crypto.HashFromString(txHash)
	if err != nil {
		panic(txHash)
	}

	extra := []byte{deposit.Chain}
	extra = append(extra, uuid.Must(uuid.FromString(deposit.AssetId)).Bytes()...)
	extra = append(extra, hash[:]...)
	switch deposit.Chain {
	case common.SafeChainEthereum, common.SafeChainPolygon:
		extra = append(extra, gc.HexToAddress(deposit.AssetAddress).Bytes()...)
	}
	extra = binary.BigEndian.AppendUint64(extra, uint64(deposit.OutputIndex))
	extra = append(extra, deposit.bigAmount(decimals).Bytes()...)
	return extra
}

func (d *Deposit) bigAmount(decimals int32) *big.Int {
	switch d.Chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		if decimals != bitcoin.ValuePrecision {
			panic(decimals)
		}
		satoshi := bitcoin.ParseSatoshi(d.Amount)
		return new(big.Int).SetInt64(satoshi)
	case common.SafeChainPolygon, common.SafeChainEthereum:
		return ethereum.ParseAmount(d.Amount, decimals)
	}
	panic(0)
}
