package keeper

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/MixinNetwork/mixin/crypto"
	"github.com/MixinNetwork/mixin/logger"
	"github.com/MixinNetwork/safe/apps/bitcoin"
	"github.com/MixinNetwork/safe/common"
	"github.com/MixinNetwork/safe/common/abi"
	"github.com/MixinNetwork/safe/keeper/store"
	"github.com/MixinNetwork/safe/mtg"
	"github.com/btcsuite/btcd/psbt/v2"
	"github.com/btcsuite/btcd/wire/v2"
	"github.com/gofrs/uuid/v5"
	"github.com/shopspring/decimal"
)

func (node *Node) processBitcoinSafeCloseAccountByInheritance(ctx context.Context, req *common.Request) ([]*mtg.Transaction, string) {
	if req.Role != common.RequestRoleObserver {
		panic(req.Role)
	}
	chain := common.SafeCurveChain(req.Curve)
	safe, err := node.store.ReadSafe(ctx, req.Holder)
	if err != nil {
		panic(fmt.Errorf("store.ReadSafe(%s) => %v", req.Holder, err))
	}
	if safe == nil || safe.Chain != chain {
		return node.failRequest(ctx, req, "")
	}
	switch safe.State {
	case SafeStateApproved, SafeStateClosed:
	default:
		return node.failRequest(ctx, req, "")
	}

	ref, err := crypto.HashFromString(req.ExtraHEX)
	if err != nil {
		logger.Printf("invalid extra: %s", req.ExtraHEX)
		return node.failRequest(ctx, req, "")
	}
	raw := node.readStorageExtraFromObserver(ctx, ref)

	opk, err := node.deriveBIP32WithPath(ctx, safe.Observer, common.DecodeHexOrPanic(safe.Path))
	if err != nil {
		panic(fmt.Errorf("bitcoin.DeriveBIP32(%s) => %v", safe.Observer, err))
	}
	signedByObserver := bitcoin.CheckTransactionPartiallySignedBy(hex.EncodeToString(raw), opk)
	logger.Printf("bitcoin.CheckTransactionPartiallySignedBy(%x, %s) => %t", raw, opk, signedByObserver)
	if !signedByObserver {
		return node.failRequest(ctx, req, "")
	}
	opsbt, _ := bitcoin.UnmarshalPartiallySignedTransaction(raw)
	if !opsbt.IsRecoveryTransaction() {
		return node.failRequest(ctx, req, "")
	}
	msgTx := opsbt.UnsignedTx
	txHash := msgTx.TxHash().String()

	if len(msgTx.TxOut) != 2 || msgTx.TxOut[1].Value != 0 {
		return node.failRequest(ctx, req, "")
	}
	receiver, err := bitcoin.ExtractPkScriptAddr(msgTx.TxOut[0].PkScript, safe.Chain)
	logger.Printf("bitcoin.ExtractPkScriptAddr(%x) => %s %v", msgTx.TxOut[0].PkScript, receiver, err)
	if err != nil {
		return node.failRequest(ctx, req, "")
	}
	if receiver == safe.Address {
		return node.failRequest(ctx, req, "")
	}

	count, err := node.store.CountUnfinishedTransactionsByHolder(ctx, safe.Holder)
	logger.Printf("store.CountUnfinishedTransactionsByHolder(%s) => %d %v", safe.Holder, count, err)
	if err != nil {
		return node.failRequest(ctx, req, "")
	}
	old, err := node.store.ReadTransaction(ctx, txHash)
	if err != nil {
		panic(err)
	}
	var mainInputs []*bitcoin.Input
	if old == nil {
		if count > 0 {
			return node.failRequest(ctx, req, "")
		}
		mainInputs, err = node.store.ListAllBitcoinUTXOsForHolder(ctx, req.Holder)
		logger.Printf("store.ListAllBitcoinUTXOsForHolder(%s) => %d %v", safe.Holder, len(mainInputs), err)
		if err != nil {
			panic(fmt.Errorf("store.ListAllBitcoinUTXOsForHolder(%s) => %v", req.Holder, err))
		}
	} else {
		// bitcoin inheritance close account also sets the output state to done without waiting for
		// all signatures are collected, but normal and recovery bitcoin transactions are not like this
		// so when signer timeout and retries we can't read unspent outputs from db
		if count != 1 || old.State != common.RequestStateInitial || old.Holder != safe.Holder ||
			old.Chain != safe.Chain || safe.State != SafeStateClosed {
			return node.failRequest(ctx, req, "")
		}
		original, err := node.store.ReadRequest(ctx, old.RequestId)
		if err != nil {
			panic(err)
		}
		if original == nil || original.Action != common.ActionBitcoinSafeCloseAccountByInheritance {
			return node.failRequest(ctx, req, "")
		}

		// The first attempt already reserved these inputs and closed the Safe.
		// Retry the stored PSBT so its signature messages remain unchanged.
		raw = common.DecodeHexOrPanic(old.RawTransaction)
		opsbt, err = bitcoin.UnmarshalPartiallySignedTransaction(raw)
		if err != nil {
			panic(err)
		}
		msgTx = opsbt.UnsignedTx
		for _, in := range msgTx.TxIn {
			pop := in.PreviousOutPoint
			utxo, spentBy, err := node.store.ReadBitcoinUTXO(ctx, pop.Hash.String(), int(pop.Index))
			if err != nil {
				panic(err)
			}
			if utxo == nil || spentBy != txHash {
				return node.failRequest(ctx, req, "")
			}
			mainInputs = append(mainInputs, utxo)
		}
	}
	if len(mainInputs) == 0 {
		return node.failRequest(ctx, req, "")
	}
	if !bitcoin.CheckTransactionInputs(msgTx, mainInputs) {
		logger.Printf("bitcoin.CheckTransactionInputs(%s) => false", txHash)
		return node.failRequest(ctx, req, "")
	}
	transactionInputs := store.TransactionInputsFromBitcoin(mainInputs)

	rpc, _ := node.bitcoinParams(safe.Chain)
	info, err := node.store.ReadLatestNetworkInfo(ctx, safe.Chain, req.CreatedAt)
	logger.Printf("store.ReadLatestNetworkInfo(%d) => %v %v", safe.Chain, info, err)
	if err != nil {
		panic(err)
	}
	if info == nil {
		return node.failRequest(ctx, req, "")
	}
	lock, err := node.store.ReadActiveInheritanceLockByHolder(ctx, safe.Holder)
	if err != nil {
		panic(err)
	}
	if lock == nil || lock.State != common.RequestStateDone {
		logger.Printf("invalid lock to close account: %v", lock)
		return node.failRequest(ctx, req, "")
	}
	if !bitcoin.CheckTransactionReturnId(msgTx, lock.LockId) {
		logger.Printf("bitcoin.CheckTransactionReturnId(%s, %s) => false", txHash, lock.LockId)
		return node.failRequest(ctx, req, "")
	}

	var total int64
	var requests []*store.SignatureRequest
	for idx := range msgTx.TxIn {
		pop := msgTx.TxIn[idx].PreviousOutPoint
		required := node.checkBitcoinUTXOSignatureRequired(ctx, pop)
		logger.Printf("node.checkBitcoinUTXOSignatureRequired(%s, %d) => %t", pop.Hash.String(), pop.Index, required)
		if !required {
			continue
		}

		_, bo, err := bitcoin.RPCGetTransactionOutput(ctx, safe.Chain, rpc, pop.Hash.String(), int64(pop.Index))
		logger.Printf("bitcoin.RPCGetTransactionOutput(%s, %d) => %v %v", pop.Hash.String(), pop.Index, bo, err)
		if err != nil {
			panic(err)
		}
		if bo == nil || !bitcoin.CheckTimelock(safe.Chain, info.Height, bo.Height, lock.Duration) {
			panic(fmt.Errorf("invalid timelock sequence to close account %v %d", bo, info.Height))
		}
		total = total + bo.Satoshi

		pending, err := node.checkTransactionIndexSignaturePending(ctx, txHash, idx, req)
		logger.Printf("node.checkTransactionIndexSignaturePending(%s, %d) => %t %v", txHash, idx, pending, err)
		if err != nil {
			panic(err)
		} else if pending {
			continue
		}

		sr := &store.SignatureRequest{
			TransactionHash: txHash,
			InputIndex:      idx,
			Signer:          safe.Signer,
			Curve:           req.Curve,
			Message:         hex.EncodeToString(opsbt.SigHash(idx)),
			State:           common.RequestStateInitial,
			CreatedAt:       req.CreatedAt,
			UpdatedAt:       req.CreatedAt,
		}
		sr.RequestId = common.UniqueId(req.Id, sr.Message)
		requests = append(requests, sr)
	}
	if total != msgTx.TxOut[0].Value {
		return node.failRequest(ctx, req, "")
	}

	amt := decimal.New(msgTx.TxOut[0].Value, -bitcoin.ValuePrecision)
	data := common.MarshalJSONOrPanic([]map[string]string{{
		"receiver": receiver,
		"amount":   amt.String(),
	}})
	tx := &store.Transaction{
		TransactionHash: txHash,
		RawTransaction:  hex.EncodeToString(raw),
		Holder:          req.Holder,
		Chain:           safe.Chain,
		State:           common.RequestStateInitial,
		Data:            string(data),
		RequestId:       req.Id,
		CreatedAt:       req.CreatedAt,
		UpdatedAt:       req.CreatedAt,
	}

	txs := node.buildSignerSignRequests(ctx, req, requests, safe.Path)
	if len(txs) == 0 {
		return node.failRequest(ctx, req, "")
	}

	err = node.store.CloseAccountByInheritanceWithRequest(ctx, req, tx, transactionInputs, requests, lock, txs)
	if err != nil {
		panic(fmt.Errorf("store.CloseAccountByInheritanceWithRequest(%s) => %v", txHash, err))
	}
	return txs, ""
}

// This will close the account and move all funds to recovery address.
// For Ethereum, the smart contract account should have a function to move
// all assets to the recovery address, and the safe asset here used is safeETH.
// For Mixin, just accepts safeXIN and build many transactions for all assets.
// For Ethereum or Mixin, it's mandatory to have some minimum ETH or XIN
// in the account for it to be active.
//
// Recovery Processes With Holder Key:
// 1 account holder build transaction raw and sign, POST /accounts/:id with action 'close' to submit recovery request
// 2 account observer sign transaction raw of holder signed recovery transaction, POST /recoveries/:address (the address of account)
// 3 transfer fee to Safe Observer Node to activate recovery
// Recovery Processes Without Holder Key:
// 1 propose recovery tx
// 2 POST /accounts/:id with action 'close' to submit recovery request
// 3 account observer sign transaction raw of holder signed recovery transaction, POST /recoveries/:address (the address of account)
// 4 transfer fee to Safe Observer Node to activate recovery
func (node *Node) processBitcoinSafeCloseAccount(ctx context.Context, req *common.Request) ([]*mtg.Transaction, string) {
	if req.Role != common.RequestRoleObserver {
		panic(req.Role)
	}
	chain := common.SafeCurveChain(req.Curve)
	safe, err := node.store.ReadSafe(ctx, req.Holder)
	if err != nil {
		panic(fmt.Errorf("store.ReadSafe(%s) => %v", req.Holder, err))
	}
	if safe == nil || safe.Chain != chain {
		return node.failRequest(ctx, req, "")
	}
	switch safe.State {
	case SafeStateApproved, SafeStateClosed:
	default:
		return node.failRequest(ctx, req, "")
	}

	extra := req.ExtraBytes()
	if len(extra) != 48 {
		return node.failRequest(ctx, req, "")
	}
	var ref crypto.Hash
	copy(ref[:], extra[16:])
	raw := node.readStorageExtraFromObserver(ctx, ref)

	opk, err := node.deriveBIP32WithPath(ctx, safe.Observer, common.DecodeHexOrPanic(safe.Path))
	if err != nil {
		panic(fmt.Errorf("bitcoin.DeriveBIP32(%s) => %v", safe.Observer, err))
	}
	signedByObserver := bitcoin.CheckTransactionPartiallySignedBy(hex.EncodeToString(raw), opk)
	logger.Printf("bitcoin.CheckTransactionPartiallySignedBy(%x, %s) => %t", raw, opk, signedByObserver)
	if !signedByObserver {
		return node.failRequest(ctx, req, "")
	}
	opsbt, _ := bitcoin.UnmarshalPartiallySignedTransaction(raw)
	if !opsbt.IsRecoveryTransaction() {
		return node.failRequest(ctx, req, "")
	}
	msgTx := opsbt.UnsignedTx
	txHash := msgTx.TxHash().String()

	if len(msgTx.TxOut) != 2 || msgTx.TxOut[1].Value != 0 {
		return node.failRequest(ctx, req, "")
	}
	receiver, err := bitcoin.ExtractPkScriptAddr(msgTx.TxOut[0].PkScript, safe.Chain)
	logger.Printf("bitcoin.ExtractPkScriptAddr(%x) => %s %v", msgTx.TxOut[0].PkScript, receiver, err)
	if err != nil {
		return node.failRequest(ctx, req, "")
	}
	if receiver == safe.Address {
		return node.failRequest(ctx, req, "")
	}

	count, err := node.store.CountUnfinishedTransactionsByHolder(ctx, safe.Holder)
	logger.Printf("store.CountUnfinishedTransactionsByHolder(%s) => %d %v", safe.Holder, count, err)
	if err != nil {
		return node.failRequest(ctx, req, "")
	}

	mainInputs, err := node.store.ListAllBitcoinUTXOsForHolder(ctx, req.Holder)
	if err != nil {
		panic(fmt.Errorf("store.ListAllBitcoinUTXOsForHolder(%s) => %v", req.Holder, err))
	}
	rid, err := uuid.FromBytes(extra[:16])
	if err != nil {
		return node.failRequest(ctx, req, "")
	}
	if rid.String() == uuid.Nil.String() {
		if count != 0 || !bitcoin.CheckTransactionInputs(msgTx, mainInputs) {
			return node.failRequest(ctx, req, "")
		}
		txs, asset := node.closeBitcoinAccountWithHolder(ctx, req, safe, raw, mainInputs, receiver)
		logger.Printf("node.closeBitcoinAccountWithHolder(%v, %s) => %v %s", req, receiver, txs, asset)
		return txs, asset
	}

	if count != 1 {
		return node.failRequest(ctx, req, "")
	}
	if len(mainInputs) != 0 {
		return node.failRequest(ctx, req, "")
	}
	tx, err := node.store.ReadTransactionByRequestId(ctx, rid.String())
	if err != nil {
		panic(fmt.Errorf("store.ReadTransactionByRequestId(%v) => %s %v", req, rid.String(), err))
	} else if tx == nil {
		return node.failRequest(ctx, req, "")
	} else if tx.State == common.RequestStateDone {
		return node.failRequest(ctx, req, "")
	} else if tx.Holder != req.Holder {
		return node.failRequest(ctx, req, "")
	}
	b := common.DecodeHexOrPanic(tx.RawTransaction)
	psbt, _ := bitcoin.UnmarshalPartiallySignedTransaction(b)
	if msgTx.TxHash() != psbt.UnsignedTx.TxHash() {
		return node.failRequest(ctx, req, "")
	}

	rpc, _ := node.bitcoinParams(safe.Chain)
	info, err := node.store.ReadLatestNetworkInfo(ctx, safe.Chain, req.CreatedAt)
	logger.Printf("store.ReadLatestNetworkInfo(%d) => %v %v", safe.Chain, info, err)
	if err != nil {
		panic(err)
	}
	if info == nil {
		return node.failRequest(ctx, req, "")
	}

	var total int64
	var requests []*store.SignatureRequest
	for idx := range msgTx.TxIn {
		pop := msgTx.TxIn[idx].PreviousOutPoint
		required := node.checkBitcoinUTXOSignatureRequired(ctx, pop)
		logger.Printf("node.checkBitcoinUTXOSignatureRequired(%s, %d) => %t", pop.Hash.String(), pop.Index, required)
		if !required {
			continue
		}

		_, bo, err := bitcoin.RPCGetTransactionOutput(ctx, safe.Chain, rpc, pop.Hash.String(), int64(pop.Index))
		logger.Printf("bitcoin.RPCGetTransactionOutput(%s, %d) => %v %v", pop.Hash.String(), pop.Index, bo, err)
		if err != nil {
			panic(err)
		}
		if bo == nil || !bitcoin.CheckTimelock(safe.Chain, info.Height, bo.Height, safe.Timelock) {
			panic(fmt.Errorf("invalid timelock sequence to close account %v %d", bo, info.Height))
		}
		total = total + bo.Satoshi

		pending, err := node.checkTransactionIndexSignaturePending(ctx, txHash, idx, req)
		logger.Printf("node.checkTransactionIndexSignaturePending(%s, %d) => %t %v", txHash, idx, pending, err)
		if err != nil {
			panic(err)
		} else if pending {
			continue
		}

		sr := &store.SignatureRequest{
			TransactionHash: txHash,
			InputIndex:      idx,
			Signer:          safe.Signer,
			Curve:           req.Curve,
			Message:         hex.EncodeToString(opsbt.SigHash(idx)),
			State:           common.RequestStateInitial,
			CreatedAt:       req.CreatedAt,
			UpdatedAt:       req.CreatedAt,
		}
		sr.RequestId = common.UniqueId(req.Id, sr.Message)
		requests = append(requests, sr)
	}
	if total != msgTx.TxOut[0].Value {
		return node.failRequest(ctx, req, "")
	}

	txs := node.buildSignerSignRequests(ctx, req, requests, safe.Path)
	if len(txs) == 0 {
		return node.failRequest(ctx, req, "")
	}
	if safe.State == SafeStateApproved {
		err = node.store.CloseAccountBySignatureRequestsWithRequest(ctx, requests, txHash, "", req, txs)
		logger.Printf("store.CloseAccountBySignatureRequestsWithRequest(%s, %v, %v) => %v", txHash, len(requests), req, err)
		if err != nil {
			panic(fmt.Errorf("store.WriteSignatureRequestsWithRequest(%s) => %v", txHash, err))
		}
	} else {
		err = node.store.WriteSignatureRequestsWithRequest(ctx, requests, txHash, "", req, txs)
		logger.Printf("store.WriteSignatureRequestsWithRequest(%s, %d, %v) => %v", txHash, len(requests), req, err)
		if err != nil {
			panic(fmt.Errorf("store.WriteSignatureRequestsWithRequest(%s) => %v", txHash, err))
		}
	}
	return txs, ""
}

func (node *Node) closeBitcoinAccountWithHolder(ctx context.Context, req *common.Request, safe *store.Safe, raw []byte, mainInputs []*bitcoin.Input, receiver string) ([]*mtg.Transaction, string) {
	opsbt, _ := bitcoin.UnmarshalPartiallySignedTransaction(raw)
	msgTx := opsbt.UnsignedTx
	txHash := msgTx.TxHash().String()
	signedByHolder := bitcoin.CheckTransactionPartiallySignedBy(hex.EncodeToString(raw), safe.Holder)
	logger.Printf("bitcoin.CheckTransactionPartiallySignedBy(%x, %s) => %t", raw, safe.Holder, signedByHolder)
	if !signedByHolder {
		return node.failRequest(ctx, req, "")
	}

	amt := decimal.New(msgTx.TxOut[0].Value, -bitcoin.ValuePrecision)
	data := common.MarshalJSONOrPanic([]map[string]string{{
		"receiver": receiver,
		"amount":   amt.String(),
	}})
	tx := &store.Transaction{
		TransactionHash: txHash,
		RawTransaction:  hex.EncodeToString(raw),
		Holder:          req.Holder,
		Chain:           safe.Chain,
		State:           common.RequestStateDone,
		Data:            string(data),
		RequestId:       req.Id,
		CreatedAt:       req.CreatedAt,
		UpdatedAt:       req.CreatedAt,
	}

	stx := node.buildStorageTransaction(ctx, req, []byte(common.Base91Encode(opsbt.Marshal())))
	if stx == nil {
		return node.failRequest(ctx, req, "")
	}
	txs := []*mtg.Transaction{stx}

	id := common.UniqueId(tx.TransactionHash, stx.TraceId)
	typ := byte(common.ActionBitcoinSafeApproveTransaction)
	crv := common.SafeChainCurve(safe.Chain)
	t := node.buildObserverResponseWithStorageTraceId(ctx, id, req.Output, typ, crv, stx.TraceId)
	if t == nil {
		return node.failRequest(ctx, req, "")
	}
	txs = append(txs, t)

	transactionInputs := store.TransactionInputsFromBitcoin(mainInputs)
	err := node.store.CloseAccountByTransactionWithRequest(ctx, tx, transactionInputs, common.RequestStateDone, txs, req)
	if err != nil {
		panic(err)
	}
	return txs, ""
}

func (node *Node) processBitcoinSafeProposeAccount(ctx context.Context, req *common.Request) ([]*mtg.Transaction, string) {
	if req.Role != common.RequestRoleHolder {
		panic(req.Role)
	}
	rce := req.ExtraBytes()
	ver, err := node.group.ReadKernelTransactionUntilSufficient(ctx, req.MixinHash.String())
	if err != nil {
		panic(err)
	}
	if len(rce) == 32 && len(ver.References) == 1 && ver.References[0].String() == req.ExtraHEX {
		stx, err := node.group.ReadKernelTransactionUntilSufficient(ctx, ver.References[0].String())
		if err != nil {
			panic(err)
		}
		rce = stx.Extra
	}
	arp, err := req.ParseMixinRecipient(ctx, node.mixin, rce)
	logger.Printf("req.ParseMixinRecipient(%v) => %v %v", req, arp, err)
	if err != nil {
		return node.failRequest(ctx, req, "")
	}
	existed, err := node.store.CheckHolderUsed(ctx, req.Holder, req.Curve, arp.Observer)
	logger.Printf("store.CheckHolderUsed(%s, %d, %s) => %t %v", req.Holder, req.Curve, arp.Observer, existed, err)
	if err != nil {
		panic(err)
	} else if existed {
		return node.failRequest(ctx, req, "")
	}
	chain := common.SafeCurveChain(req.Curve)

	plan, err := node.store.ReadLatestOperationParams(ctx, chain, req.CreatedAt)
	logger.Printf("store.ReadLatestOperationParams(%d) => %v %v", chain, plan, err)
	if err != nil {
		panic(fmt.Errorf("node.ReadLatestOperationParams(%d) => %v", chain, err))
	} else if plan == nil || !plan.OperationPriceAmount.IsPositive() {
		return node.refundAndFailRequest(ctx, req, arp.Receivers, int(arp.Threshold))
	}
	if req.AssetId != plan.OperationPriceAsset {
		return node.failRequest(ctx, req, "")
	}
	if req.Amount.Cmp(plan.OperationPriceAmount) < 0 {
		return node.failRequest(ctx, req, "")
	}
	existing, err := node.store.ReadSafeProposalByHolder(ctx, req.Holder)
	if err != nil {
		panic(fmt.Errorf("store.ReadSafeProposalByHolder(%s) => %v", req.Holder, err))
	} else if existing != nil {
		return node.failRequest(ctx, req, "")
	}
	safe, err := node.store.ReadSafe(ctx, req.Holder)
	if err != nil {
		panic(fmt.Errorf("store.ReadSafe(%s) => %v", req.Holder, err))
	} else if safe != nil {
		return node.failRequest(ctx, req, "")
	}
	old, err := node.store.ReadSafeProposal(ctx, req.Id)
	if err != nil {
		panic(fmt.Errorf("store.ReadSafeProposal(%s) => %v", req.Id, err))
	} else if old != nil {
		return node.failRequest(ctx, req, "")
	}

	signer, observer, err := node.store.AssignSignerAndObserverToHolder(ctx, req, SafeKeyBackupMaturity, arp.Observer)
	logger.Printf("store.AssignSignerAndObserverToHolder(%s) => %s %s %v", req.Holder, signer, observer, err)
	if err != nil {
		panic(fmt.Errorf("store.AssignSignerAndObserverToHolder(%v) => %v", req, err))
	}
	if signer == "" || observer == "" {
		return node.refundAndFailRequest(ctx, req, arp.Receivers, int(arp.Threshold))
	}
	if arp.Observer != "" && arp.Observer != observer {
		panic(fmt.Errorf("store.AssignSignerAndObserverToHolder(%v) => %v %s", req, arp, observer))
	}
	if !common.CheckUnique(req.Holder, signer, observer) {
		panic(fmt.Errorf("common.CheckUnique(%s, %s, %s)", req.Holder, signer, observer))
	}
	path := bitcoinDefaultDerivationPath()

	wsa, err := node.buildBitcoinWitnessAccountWithDerivation(ctx, req.Holder, signer, observer, path, arp.Timelock, chain)
	logger.Verbosef("node.buildBitcoinWitnessAccountWithDerivation(%v) => %v %v", req, wsa, err)
	if err != nil {
		panic(err)
	}
	old, err = node.store.ReadSafeProposalByAddress(ctx, wsa.Address)
	if err != nil {
		panic(fmt.Errorf("store.ReadSafeProposalByAddress(%s) => %v", wsa.Address, err))
	} else if old != nil {
		return node.failRequest(ctx, req, "")
	}

	extra := wsa.Marshal()
	stx := node.buildStorageTransaction(ctx, req, []byte(common.Base91Encode(extra)))
	if stx == nil {
		return node.refundAndFailRequest(ctx, req, arp.Receivers, int(arp.Threshold))
	}
	txs := []*mtg.Transaction{stx}

	typ := byte(common.ActionBitcoinSafeProposeAccount)
	crv := common.SafeChainCurve(chain)
	t := node.buildObserverResponseWithStorageTraceId(ctx, req.Id, req.Output, typ, crv, stx.TraceId)
	if t == nil {
		return node.refundAndFailRequest(ctx, req, arp.Receivers, int(arp.Threshold))
	}
	txs = append(txs, t)

	sp := &store.SafeProposal{
		RequestId: req.Id,
		Chain:     chain,
		Holder:    req.Holder,
		Signer:    signer,
		Observer:  observer,
		Timelock:  arp.Timelock,
		Path:      hex.EncodeToString(path),
		Address:   wsa.Address,
		Extra:     extra,
		Receivers: arp.Receivers,
		Threshold: arp.Threshold,
		CreatedAt: req.CreatedAt,
		UpdatedAt: req.CreatedAt,
	}
	err = node.store.WriteSafeProposalWithRequest(ctx, sp, txs, req)
	if err != nil {
		panic(err)
	}
	return txs, ""
}

func (node *Node) processBitcoinSafeApproveAccount(ctx context.Context, req *common.Request) ([]*mtg.Transaction, string) {
	if req.Role != common.RequestRoleObserver {
		panic(req.Role)
	}
	old, err := node.store.ReadSafe(ctx, req.Holder)
	if err != nil {
		panic(fmt.Errorf("store.ReadSafe(%s) => %v", req.Holder, err))
	} else if old != nil {
		return node.failRequest(ctx, req, "")
	}
	chain := common.SafeCurveChain(req.Curve)
	_, assetId := node.bitcoinParams(chain)
	safeAssetId := node.getBondAssetId(ctx, node.conf.PolygonKeeperDepositEntry, assetId, req.Holder)

	extra := req.ExtraBytes()
	if len(extra) < 64 {
		return node.failRequest(ctx, req, "")
	}
	rid, err := uuid.FromBytes(extra[:16])
	if err != nil {
		return node.failRequest(ctx, req, "")
	}
	sp, err := node.store.ReadSafeProposal(ctx, rid.String())
	if err != nil {
		panic(fmt.Errorf("store.ReadSafeProposal(%v) => %s %v", req, rid.String(), err))
	} else if sp == nil {
		return node.failRequest(ctx, req, "")
	} else if sp.Holder != req.Holder {
		return node.failRequest(ctx, req, "")
	} else if sp.Chain != chain {
		return node.failRequest(ctx, req, "")
	}

	ms := fmt.Sprintf("APPROVE:%s:%s", rid.String(), sp.Address)
	msg := bitcoin.HashMessageForSignature(ms, sp.Chain)
	err = bitcoin.VerifySignatureDER(req.Holder, msg, extra[16:])
	logger.Printf("bitcoin.VerifySignatureDER(%v) => %v", req, err)
	if err != nil {
		return node.failRequest(ctx, req, "")
	}

	spr, err := node.store.ReadRequest(ctx, sp.RequestId)
	if err != nil {
		panic(fmt.Errorf("store.ReadRequest(%s) => %v", sp.RequestId, err))
	}

	stx := node.buildStorageTransaction(ctx, req, []byte(common.Base91Encode(sp.Extra)))
	if stx == nil {
		return node.failRequest(ctx, req, "")
	}
	txs := []*mtg.Transaction{stx}

	typ := byte(common.ActionBitcoinSafeApproveAccount)
	crv := common.SafeChainCurve(sp.Chain)
	t := node.buildObserverResponseWithAssetAndStorageTraceId(ctx, req.Id, req.Output, typ, crv, spr.AssetId, spr.Amount.String(), stx.TraceId)
	if t == nil {
		return node.failRequest(ctx, req, spr.AssetId)
	}
	txs = append(txs, t)

	safe := &store.Safe{
		Holder:      sp.Holder,
		Chain:       sp.Chain,
		Signer:      sp.Signer,
		Observer:    sp.Observer,
		Timelock:    sp.Timelock,
		Path:        sp.Path,
		Address:     sp.Address,
		Extra:       sp.Extra,
		Receivers:   sp.Receivers,
		Threshold:   sp.Threshold,
		RequestId:   req.Id,
		State:       SafeStateApproved,
		SafeAssetId: safeAssetId,
		CreatedAt:   req.CreatedAt,
		UpdatedAt:   req.CreatedAt,
	}
	err = node.store.WriteSafeWithRequest(ctx, safe, txs, req)
	if err != nil {
		panic(err)
	}
	return txs, ""
}

func (node *Node) processBitcoinSafeProposeTransaction(ctx context.Context, req *common.Request) ([]*mtg.Transaction, string) {
	if req.Role != common.RequestRoleHolder {
		panic(req.Role)
	}
	chain := common.SafeCurveChain(req.Curve)
	safe, err := node.store.ReadSafe(ctx, req.Holder)
	if err != nil {
		panic(fmt.Errorf("store.ReadSafe(%s) => %v", req.Holder, err))
	}
	if safe == nil || safe.Chain != chain {
		return node.failRequest(ctx, req, "")
	}
	if safe.State != SafeStateApproved {
		return node.failRequest(ctx, req, "")
	}
	if safe.SafeAssetId != req.AssetId {
		return node.failRequest(ctx, req, "")
	}

	assetId := common.SafeBitcoinChainId
	switch safe.Chain {
	case common.SafeChainBitcoin:
	case common.SafeChainLitecoin:
		assetId = common.SafeLitecoinChainId
	default:
		panic(safe.Chain)
	}

	meta, err := node.fetchAssetMeta(ctx, req.AssetId)
	logger.Printf("node.fetchAssetMeta(%s) => %v %v", req.AssetId, meta, err)
	if err != nil {
		panic(fmt.Errorf("node.fetchAssetMeta(%s) => %v", req.AssetId, err))
	}
	if meta.Chain != common.SafeChainPolygon {
		return node.failRequest(ctx, req, "")
	}
	deployed, err := abi.CheckFactoryAssetDeployed(ctx, node.conf.PolygonRPC, meta.AssetKey)
	logger.Printf("abi.CheckFactoryAssetDeployed(%s) => %v %v", meta.AssetKey, deployed, err)
	if err != nil || deployed.Sign() <= 0 {
		panic(fmt.Errorf("abi.CheckFactoryAssetDeployed(%s) => %v", meta.AssetKey, err))
	}
	id := uuid.Must(uuid.FromBytes(deployed.Bytes()))
	if id.String() != assetId {
		return node.failRequest(ctx, req, "")
	}

	plan, err := node.store.ReadLatestOperationParams(ctx, safe.Chain, req.CreatedAt)
	logger.Printf("store.ReadLatestOperationParams(%d) => %v %v", safe.Chain, plan, err)
	if err != nil {
		panic(fmt.Errorf("store.ReadLatestOperationParams(%d) => %v", safe.Chain, err))
	} else if plan == nil || !plan.TransactionMinimum.IsPositive() {
		return node.refundAndFailRequest(ctx, req, safe.Receivers, int(safe.Threshold))
	}
	if req.Amount.Cmp(plan.TransactionMinimum) < 0 {
		return node.failRequest(ctx, req, "")
	}

	entry := node.fetchBondAssetReceiver(ctx, safe.Address, id.String())
	safeAssetId := node.getBondAssetId(ctx, entry, id.String(), req.Holder)
	logger.Printf("node.getBondAssetId(%s, %s, %s) => %s", entry, id.String(), req.Holder, safeAssetId)
	if req.AssetId != safeAssetId {
		panic(req.AssetId)
	}

	extra := req.ExtraBytes()
	if len(extra) < 33 {
		return node.failRequest(ctx, req, "")
	}
	flag, extra := extra[0], extra[1:]

	mainInputs, err := node.store.ListAllBitcoinUTXOsForHolder(ctx, req.Holder)
	if err != nil {
		panic(fmt.Errorf("store.ListAllBitcoinUTXOsForHolder(%s) => %v", req.Holder, err))
	}

	var lock *store.InheritanceLock
	switch flag {
	case common.FlagProposeNormalTransaction:
	case common.FlagProposeRecoveryTransaction:
		info, err := node.store.ReadLatestNetworkInfo(ctx, safe.Chain, time.Now())
		if err != nil || info == nil {
			panic(fmt.Errorf("store.ReadLatestNetworkInfo(%d) => %v %v", safe.Chain, info, err))
		}
		rpc, _ := node.bitcoinParams(safe.Chain)

		for _, input := range mainInputs {
			input.RouteBackup = true
			_, bo, err := bitcoin.RPCGetTransactionOutput(ctx, safe.Chain, rpc, input.TransactionHash, int64(input.Index))
			logger.Printf("bitcoin.RPCGetTransactionOutput(%s, %d) => %v %v", input.TransactionHash, input.Index, bo, err)
			if err != nil {
				panic(err)
			}
			if bo == nil || !bitcoin.CheckTimelock(safe.Chain, info.Height, bo.Height, safe.Timelock) {
				return node.refundAndFailRequest(ctx, req, safe.Receivers, int(safe.Threshold))
			}
		}
	case common.FlagProposeSetInheritance, common.FlagProposeRemoveInheritance:
		lock, extra, err = node.processSafeInheritanceLock(ctx, req, safe, flag, extra)
		if err != nil {
			logger.Printf("node.processSafeInheritanceLock(%v, %d) => %s", req, flag, err)
			return node.failRequest(ctx, req, "")
		}
	default:
		return node.failRequest(ctx, req, "")
	}

	iid, err := uuid.FromBytes(extra[:16])
	if err != nil || iid.String() == uuid.Nil.String() {
		return node.failRequest(ctx, req, "")
	}
	info, err := node.store.ReadNetworkInfo(ctx, iid.String())
	logger.Printf("store.ReadNetworkInfo(%s) => %v %v", iid.String(), info, err)
	if err != nil {
		panic(fmt.Errorf("store.ReadNetworkInfo(%s) => %v", iid.String(), err))
	}
	if info == nil || info.Chain != safe.Chain {
		return node.failRequest(ctx, req, "")
	}

	var outputs []*bitcoin.Output
	ver, _ := node.group.ReadKernelTransactionUntilSufficient(ctx, req.MixinHash.String())
	if len(extra[16:]) == 32 && len(ver.References) == 1 && ver.References[0].String() == hex.EncodeToString(extra[16:]) {
		stx, _ := node.group.ReadKernelTransactionUntilSufficient(ctx, ver.References[0].String())
		extra := stx.Extra
		var recipients [][2]string // TODO better encoding
		err = json.Unmarshal(extra, &recipients)
		if err != nil {
			return node.failRequest(ctx, req, "")
		}
		for _, rp := range recipients {
			script, err := bitcoin.ParseAddress(rp[0], safe.Chain)
			logger.Printf("bitcoin.ParseAddress(%s, %d) => %x %v", string(extra), safe.Chain, script, err)
			if err != nil {
				return node.failRequest(ctx, req, "")
			}
			amt, err := decimal.NewFromString(rp[1])
			if err != nil {
				return node.failRequest(ctx, req, "")
			}
			satoshi, err := parseTransactionAmount(amt, bitcoin.ValuePrecision, 63)
			if err != nil {
				return node.failRequest(ctx, req, "")
			}
			if parsed := bitcoin.ParseSatoshi(amt.String()); parsed != satoshi.Int64() {
				panic(fmt.Errorf("bitcoin amount mismatch: %s != %d", satoshi, parsed))
			}
			if amt.Cmp(plan.TransactionMinimum) < 0 {
				return node.failRequest(ctx, req, "")
			}
			outputs = append(outputs, &bitcoin.Output{
				Address: rp[0],
				Satoshi: satoshi.Int64(),
			})
		}
	} else {
		script, err := bitcoin.ParseAddress(string(extra[16:]), safe.Chain)
		logger.Printf("bitcoin.ParseAddress(%s, %d) => %x %v", string(extra), safe.Chain, script, err)
		if err != nil {
			return node.failRequest(ctx, req, "")
		}
		satoshi, err := parseTransactionAmount(req.Amount, bitcoin.ValuePrecision, 63)
		if err != nil {
			return node.failRequest(ctx, req, "")
		}
		if parsed := bitcoin.ParseSatoshi(req.Amount.String()); parsed != satoshi.Int64() {
			panic(fmt.Errorf("bitcoin amount mismatch: %s != %d", satoshi, parsed))
		}
		outputs = []*bitcoin.Output{{
			Address: string(extra[16:]),
			Satoshi: satoshi.Int64(),
		}}
	}

	total := decimal.Zero
	recipients := make([]map[string]string, len(outputs))
	for i, out := range outputs {
		amt := decimal.New(out.Satoshi, -bitcoin.ValuePrecision)
		recipients[i] = map[string]string{
			"receiver": out.Address, "amount": amt.String(),
		}
		total = total.Add(amt)
	}
	if len(outputs) > 256 || !total.Equal(req.Amount) {
		return node.failRequest(ctx, req, "")
	}

	psbt, err := bitcoin.BuildPartiallySignedTransaction(mainInputs, outputs, req.Operation().IdBytes(), safe.Chain)
	logger.Printf("bitcoin.BuildPartiallySignedTransaction(%v) => %v %v", req, psbt, err)
	if bitcoin.IsInsufficientInputError(err) {
		return node.refundAndFailRequest(ctx, req, safe.Receivers, int(safe.Threshold))
	}
	if err != nil {
		panic(fmt.Errorf("bitcoin.BuildPartiallySignedTransaction(%v) => %v", req, err))
	}

	extra = psbt.Marshal()
	stx := node.buildStorageTransaction(ctx, req, []byte(common.Base91Encode(extra)))
	if stx == nil {
		return node.refundAndFailRequest(ctx, req, safe.Receivers, int(safe.Threshold))
	}
	txs := []*mtg.Transaction{stx}

	typ := byte(common.ActionBitcoinSafeProposeTransaction)
	crv := common.SafeChainCurve(safe.Chain)
	t := node.buildObserverResponseWithStorageTraceId(ctx, req.Id, req.Output, typ, crv, stx.TraceId)
	if t == nil {
		return node.refundAndFailRequest(ctx, req, safe.Receivers, int(safe.Threshold))
	}
	txs = append(txs, t)

	data := common.MarshalJSONOrPanic(recipients)
	tx := &store.Transaction{
		TransactionHash: psbt.Hash(),
		RawTransaction:  hex.EncodeToString(extra),
		Holder:          req.Holder,
		Chain:           safe.Chain,
		AssetId:         assetId,
		State:           common.RequestStateInitial,
		Data:            string(data),
		RequestId:       req.Id,
		CreatedAt:       req.CreatedAt,
		UpdatedAt:       req.CreatedAt,
	}
	transactionInputs := store.TransactionInputsFromBitcoin(mainInputs)
	err = node.store.WriteTransactionWithRequest(ctx, tx, transactionInputs, lock, txs, req)
	if err != nil {
		panic(err)
	}
	return txs, ""
}

func (node *Node) processBitcoinSafeApproveTransaction(ctx context.Context, req *common.Request) ([]*mtg.Transaction, string) {
	if req.Role != common.RequestRoleObserver {
		panic(req.Role)
	}
	chain := common.SafeCurveChain(req.Curve)
	safe, err := node.store.ReadSafe(ctx, req.Holder)
	if err != nil {
		panic(fmt.Errorf("store.ReadSafe(%s) => %v", req.Holder, err))
	}
	if safe == nil || safe.Chain != chain {
		return node.failRequest(ctx, req, "")
	}

	extra := req.ExtraBytes()
	if len(extra) != 48 {
		return node.failRequest(ctx, req, "")
	}
	rid, err := uuid.FromBytes(extra[:16])
	if err != nil {
		return node.failRequest(ctx, req, "")
	}
	tx, err := node.store.ReadTransactionByRequestId(ctx, rid.String())
	if err != nil {
		panic(fmt.Errorf("store.ReadTransactionByRequestId(%v) => %s %v", req, rid.String(), err))
	} else if tx == nil {
		return node.failRequest(ctx, req, "")
	} else if tx.State == common.RequestStateDone {
		return node.failRequest(ctx, req, "")
	} else if tx.Holder != req.Holder {
		return node.failRequest(ctx, req, "")
	}

	var ref crypto.Hash
	copy(ref[:], extra[16:])
	raw := node.readStorageExtraFromObserver(ctx, ref)
	signed := bitcoin.CheckTransactionPartiallySignedBy(hex.EncodeToString(raw), tx.Holder)
	logger.Printf("bitcoin.CheckTransactionPartiallySignedBy(%x, %s) => %t", raw, tx.Holder, signed)
	if !signed {
		return node.failRequest(ctx, req, "")
	}
	hpsbt, _ := bitcoin.UnmarshalPartiallySignedTransaction(raw)

	b := common.DecodeHexOrPanic(tx.RawTransaction)
	psbt, _ := bitcoin.UnmarshalPartiallySignedTransaction(b)
	msgTx := psbt.UnsignedTx
	if msgTx.TxHash() != hpsbt.UnsignedTx.TxHash() {
		return node.failRequest(ctx, req, "")
	}

	var requests []*store.SignatureRequest
	for idx := range msgTx.TxIn {
		hash := psbt.SigHash(idx)
		pop := msgTx.TxIn[idx].PreviousOutPoint
		if !bytes.Equal(hash, hpsbt.SigHash(idx)) {
			continue
		}

		required := node.checkBitcoinUTXOSignatureRequired(ctx, pop)
		logger.Printf("node.checkBitcoinUTXOSignatureRequired(%s, %d) => %t", pop.Hash.String(), pop.Index, required)
		if !required {
			continue
		}

		pending, err := node.checkTransactionIndexSignaturePending(ctx, tx.TransactionHash, idx, req)
		logger.Printf("node.checkTransactionIndexSignaturePending(%s, %d) => %t %v", tx.TransactionHash, idx, pending, err)
		if err != nil {
			panic(err)
		} else if pending {
			continue
		}

		sr := &store.SignatureRequest{
			TransactionHash: tx.TransactionHash,
			InputIndex:      idx,
			Signer:          safe.Signer,
			Curve:           req.Curve,
			Message:         hex.EncodeToString(hash),
			State:           common.RequestStateInitial,
			CreatedAt:       req.CreatedAt,
			UpdatedAt:       req.CreatedAt,
		}
		sr.RequestId = common.UniqueId(req.Id, sr.Message)
		requests = append(requests, sr)
	}

	txs := node.buildSignerSignRequests(ctx, req, requests, safe.Path)
	if len(txs) == 0 {
		return node.failRequest(ctx, req, "")
	}
	err = node.store.WriteSignatureRequestsWithRequest(ctx, requests, tx.TransactionHash, "", req, txs)
	logger.Printf("store.WriteSignatureRequestsWithRequest(%s, %d, %v) => %v", tx.TransactionHash, len(requests), req, err)
	if err != nil {
		panic(err)
	}
	return txs, ""
}

func (node *Node) processBitcoinSafeSignatureResponse(ctx context.Context, req *common.Request, safe *store.Safe, tx *store.Transaction, old *store.SignatureRequest) ([]*mtg.Transaction, string) {
	if tx.TransactionHash != old.TransactionHash {
		panic(old.TransactionHash)
	}
	if req.Role != common.RequestRoleSigner {
		panic(req.Role)
	}

	spk, err := node.deriveBIP32WithPath(ctx, safe.Signer, common.DecodeHexOrPanic(safe.Path))
	if err != nil {
		panic(fmt.Errorf("node.deriveBIP32WithPath(%s, %s) => %v", safe.Signer, safe.Path, err))
	}
	sig := req.ExtraBytes()
	msg := common.DecodeHexOrPanic(old.Message)
	err = bitcoin.VerifySignatureDER(spk, msg, sig)
	logger.Printf("bitcoin.VerifySignatureDER(%v) => %v", req, err)
	if err != nil {
		return node.failRequest(ctx, req, "")
	}

	err = node.store.FinishSignatureRequest(ctx, req)
	logger.Printf("store.FinishSignatureRequest(%s) => %v", req.Id, err)
	if err != nil {
		panic(fmt.Errorf("store.FinishSignatureRequest(%s) => %v", req.Id, err))
	}

	b := common.DecodeHexOrPanic(tx.RawTransaction)
	spsbt, _ := bitcoin.UnmarshalPartiallySignedTransaction(b)
	msgTx := spsbt.UnsignedTx

	requests, err := node.store.ListAllSignaturesForTransaction(ctx, old.TransactionHash, common.RequestStatePending)
	logger.Printf("store.ListAllSignaturesForTransaction(%s) => %d %v", old.TransactionHash, len(requests), err)
	if err != nil {
		panic(fmt.Errorf("store.ListAllSignaturesForTransaction(%s) => %v", old.TransactionHash, err))
	}

	for idx := range msgTx.TxIn {
		pop := msgTx.TxIn[idx].PreviousOutPoint
		required := node.checkBitcoinUTXOSignatureRequired(ctx, pop)
		if !required {
			continue
		}

		sr := requests[idx]
		if sr == nil {
			return node.failRequest(ctx, req, "")
		}
		hash := spsbt.SigHash(idx)
		msg := common.DecodeHexOrPanic(sr.Message)
		if !bytes.Equal(hash, msg) {
			panic(sr.Message)
		}
		sig := common.DecodeHexOrPanic(sr.Signature.String)
		err = bitcoin.VerifySignatureDER(spk, msg, sig)
		if err != nil {
			panic(sr.Signature.String)
		}
		spsbt.Inputs[idx].PartialSigs = []*psbt.PartialSig{{
			PubKey:    common.DecodeHexOrPanic(spk),
			Signature: sig,
		}}
	}

	stx := node.buildStorageTransaction(ctx, req, []byte(common.Base91Encode(spsbt.Marshal())))
	if stx == nil {
		return node.failRequest(ctx, req, "")
	}
	txs := []*mtg.Transaction{stx}

	id := common.UniqueId(old.TransactionHash, stx.TraceId)
	typ := byte(common.ActionBitcoinSafeApproveTransaction)
	crv := common.SafeChainCurve(safe.Chain)
	t := node.buildObserverResponseWithStorageTraceId(ctx, id, req.Output, typ, crv, stx.TraceId)
	if t == nil {
		return node.failRequest(ctx, req, "")
	}
	txs = append(txs, t)

	lock := node.finalizePendingSafeInheritanceLock(ctx, tx)
	logger.Printf("node.finalizePendingSafeInheritanceLock(%s) => %v", tx.RequestId, lock)
	raw := hex.EncodeToString(spsbt.Marshal())
	err = node.store.FinishTransactionSignaturesWithRequest(ctx, tx, raw, req, int64(len(msgTx.TxIn)), safe, nil, lock, txs)
	logger.Printf("store.FinishTransactionSignaturesWithRequest(%s, %s, %v, %v) => %v", old.TransactionHash, raw, req, lock, err)
	if err != nil {
		panic(err)
	}
	return txs, ""
}

func (node *Node) buildBitcoinWitnessAccountWithDerivation(ctx context.Context, holder, signer, observer string, path []byte, timelock time.Duration, chain byte) (*bitcoin.WitnessScriptAccount, error) {
	sdk, err := node.deriveBIP32WithPath(ctx, signer, path)
	logger.Verbosef("bitcoin.DeriveBIP32(%s) => %s %v", signer, sdk, err)
	if err != nil {
		return nil, fmt.Errorf("bitcoin.DeriveBIP32(%s) => %v", signer, err)
	}
	odk, err := node.deriveBIP32WithPath(ctx, observer, path)
	logger.Verbosef("bitcoin.DeriveBIP32(%s) => %s %v", observer, odk, err)
	if err != nil {
		return nil, fmt.Errorf("bitcoin.DeriveBIP32(%s) => %v", observer, err)
	}
	return bitcoin.BuildWitnessScriptAccount(holder, sdk, odk, timelock, chain)
}

func (node *Node) deriveBIP32WithPath(ctx context.Context, public string, path8 []byte) (string, error) {
	if path8[0] > 3 {
		panic(path8[0])
	}
	path32 := make([]uint32, path8[0])
	for i := range path8[0] {
		path32[i] = uint32(path8[1+i])
	}
	sk, err := node.store.ReadKey(ctx, public)
	if err != nil {
		return "", fmt.Errorf("store.ReadKey(%s) => %v", public, err)
	}
	_, sdk, err := bitcoin.DeriveBIP32(public, common.DecodeHexOrPanic(sk.Extra), path32...)
	return sdk, err
}

func (node *Node) checkTransactionIndexSignaturePending(ctx context.Context, hash string, index int, req *common.Request) (bool, error) {
	old, err := node.store.ReadPendingSignatureRequestByTransactionIndex(ctx, hash, index)
	if err != nil {
		return false, err
	}
	if old == nil {
		return false, nil
	}
	if old.State != common.RequestStateInitial {
		return true, nil
	}
	return old.CreatedAt.Add(SafeSignatureTimeout).After(req.CreatedAt), nil
}

func (node *Node) checkBitcoinUTXOSignatureRequired(ctx context.Context, pop wire.OutPoint) bool {
	utxo, _, _ := node.store.ReadBitcoinUTXO(ctx, pop.Hash.String(), int(pop.Index))
	return bitcoin.CheckMultisigHolderSignerScript(utxo.Script)
}

func (node *Node) processSafeInheritanceLock(ctx context.Context, req *common.Request, safe *store.Safe, flag byte, extra []byte) (*store.InheritanceLock, []byte, error) {
	switch flag {
	case common.FlagProposeRemoveInheritance:
		// The lock ID must be followed by the transaction's network-info ID.
		if len(extra) < 16+16 {
			return nil, nil, fmt.Errorf("invalid lock extra to remove: %x", extra)
		}
		lid, err := uuid.FromBytes(extra[:16])
		if err != nil || lid.IsNil() {
			return nil, nil, fmt.Errorf("invalid lock id to remove: %v %v", lid, err)
		}
		l, err := node.store.ReadInheritanceLock(ctx, lid.String())
		if err != nil {
			panic(err)
		}
		if l == nil || l.State != common.RequestStateDone || l.Holder != safe.Holder || l.Address != safe.Address || l.Chain != safe.Chain {
			return nil, nil, fmt.Errorf("invalid lock to remove: %v", l)
		}
		return nil, extra[16:], nil
	case common.FlagProposeSetInheritance:
		// Keep the trailing network-info ID available for the caller.
		if len(extra) < 34+16 {
			return nil, nil, fmt.Errorf("invalid lock extra to update: %x", extra)
		}
		// Hash is an opaque commitment to the holder's off-chain estate plan.
		// The keeper stores it for recovery observers to verify manually; it does
		// not interpret the commitment or bind it to an inheritance destination.
		// Recovery observers are therefore trusted to enforce the estate plan.
		hash := hex.EncodeToString(extra[:32])
		hours := binary.BigEndian.Uint16(extra[32:34])
		inheritanceLock := time.Duration(hours) * time.Hour
		if inheritanceLock-safe.Timelock < time.Hour*24*365 && !common.CheckTestEnvironment(ctx) {
			return nil, nil, fmt.Errorf("invalid inheritance duration: %s %d", req.Id, hours)
		}

		l, err := node.store.ReadLatestInheritanceLockByHolder(ctx, safe.Holder)
		if err != nil {
			panic(err)
		}
		if l != nil && l.State == common.RequestStateInitial {
			return nil, nil, fmt.Errorf("invalid inheritance lock state to update: %s %d", l.LockId, l.State)
		}
		nl := &store.InheritanceLock{
			LockId:    common.UniqueId(safe.Holder, fmt.Sprintf("%s:%s:%d", req.Id, hash, hours)),
			RequestId: req.Id,
			Hash:      hash,
			Holder:    safe.Holder,
			Address:   safe.Address,
			Chain:     safe.Chain,
			Duration:  inheritanceLock,
			State:     common.RequestStateInitial,
			CreatedAt: req.CreatedAt,
			UpdatedAt: req.CreatedAt,
		}
		return nl, extra[34:], nil
	default:
		return nil, nil, fmt.Errorf("invalid inheritance flag: %d", flag)
	}
}

func (node *Node) finalizePendingSafeInheritanceLock(ctx context.Context, tx *store.Transaction) *store.InheritanceLock {
	flag, extra := node.getTransactionFlagAndExtra(ctx, tx.RequestId)
	switch flag {
	case common.FlagProposeSetInheritance:
		lock, err := node.store.ReadInheritanceLockByRequestId(ctx, tx.RequestId)
		logger.Printf("store.ReadInheritanceLockByRequestId(%s) => %v %v", tx.RequestId, lock, err)
		if err != nil {
			panic(err)
		}
		if lock == nil || lock.State != common.RequestStateInitial || lock.Holder != tx.Holder || lock.Chain != tx.Chain {
			return nil
		}
		lock.State = common.RequestStateDone
		return lock
	case common.FlagProposeRemoveInheritance:
		if len(extra) < uuid.Size {
			return nil
		}
		lid, err := uuid.FromBytes(extra[:16])
		if err != nil || lid.IsNil() {
			logger.Printf("invalid lock id to remove: %v %v", lid, err)
			return nil
		}
		lock, err := node.store.ReadInheritanceLock(ctx, lid.String())
		logger.Printf("store.ReadInheritanceLock(%s) => %v %v", lid.String(), lock, err)
		if err != nil {
			panic(err)
		}
		if lock == nil || lock.State != common.RequestStateDone || lock.Holder != tx.Holder || lock.Chain != tx.Chain {
			return nil
		}
		lock.State = common.RequestStateFailed
		return lock
	default:
		return nil
	}
}
