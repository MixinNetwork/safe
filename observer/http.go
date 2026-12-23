package observer

// FIXME do rate limit based on IP

import (
	"bytes"
	"context"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/MixinNetwork/safe/apps/bitcoin"
	"github.com/MixinNetwork/safe/apps/ethereum"
	"github.com/MixinNetwork/safe/common"
	"github.com/MixinNetwork/safe/keeper/store"
	"github.com/btcsuite/btcd/address/v2"
	"github.com/dimfeld/httptreemux/v5"
)

//go:embed assets/favicon.ico
var FAVICON []byte
var VERSION string
var GUIDE = `
<!DOCTYPE html>
<html class="layout">
  <head>
    <meta charset="utf-8" />
    <title>Mixin Safe Developers</title>
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <meta name="description" content="Mixin Safe secures BTC using native Bitcoin multisig and timelock scripts. The holder and signer can spend funds together at any time. After the configured timelock expires, the observer can help recover funds with either the holder or signer.">
    <link href="/favicon.ico" rel="shortcut icon" type="image/vnd.microsoft.icon" />
		<script src="https://cdn.jsdelivr.net/npm/marked/marked.min.js"></script>
    <style>
      body {
        margin: 0;
        padding: 8px 16px;
      }
      article {
        max-width: 960px;
        margin: 32px auto 64px;
        font-family: sans-serif;
        font-size: 1em;
        font-weight: 300;
      }
      h1 {
        font-size: 2em;
        font-weight: 500;
      }
      h2 {
        font-size: 1.5em;
        font-weight: 500;
        margin: 24px 0 16px;
      }
      img {
        max-width: 100%;
      }
      pre, code {
        background: #F4F4F4;
        font-family: monospace;
        font-size: 1em;
      }
      pre {
        padding: 8px;
        border-radius: 4px;
      }
      pre code {
        overflow-wrap: break-word;
        white-space: pre-wrap;
      }
      p {
        overflow-wrap: break-word;
        line-height: 1.4em;
      }
    </style>
  </head>
  <body>
    <article style="display:none">README</article>
    <script>
      var article = document.getElementsByTagName('article')[0];
      article.innerHTML = marked.parse(article.childNodes[0].nodeValue);
      article.style="display:block";
    </script>
  </body>
</html>
`

func (node *Node) StartHTTP(version, readme string) {
	VERSION = version
	GUIDE = strings.TrimSpace(strings.ReplaceAll(GUIDE, "README", readme))

	router := httptreemux.New()
	router.PanicHandler = common.HandlePanic
	router.NotFoundHandler = common.HandleNotFound

	router.GET("/", node.httpIndex)
	router.GET("/favicon.ico", node.httpFavicon)
	router.GET("/chains", node.httpListChains)
	router.GET("/signers", node.httpListSigners)
	router.GET("/keepers", node.httpListKeepers)
	router.GET("/deposits", node.httpListDeposits)
	router.GET("/deposits/pending", node.httpListPendingDeposits)
	router.GET("/recoveries", node.httpListRecoveries)
	router.GET("/recoveries/:id", node.httpGetRecovery)
	router.POST("/recoveries/:id", node.httpSignRecovery)
	router.GET("/accounts/:id", node.httpGetAccount)
	router.GET("/accounts/:id/inheritances", node.httpListInheritances)
	router.POST("/accounts/:id", node.httpApproveAccount)
	router.GET("/transactions/:id", node.httpGetTransaction)
	router.POST("/transactions/:id", node.httpApproveTransaction)
	router.POST("/inheritances", node.httpCreateInheritanceTransaction)
	router.GET("/keys/:public", node.httpGetCustomKey)
	handler := common.HandleCORS(router)
	err := http.ListenAndServe(fmt.Sprintf(":%d", 7080), handler)
	if err != nil {
		panic(err)
	}
}

func (node *Node) httpIndex(w http.ResponseWriter, r *http.Request, params map[string]string) {
	if r.Host == "safe.mixin.dev" {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(GUIDE))
		return
	}

	common.RenderJSON(w, r, http.StatusOK, map[string]any{
		"version":  VERSION,
		"observer": node.conf.App.AppId,
		"bond": map[string]any{
			"chain":    137,
			"contract": node.conf.PolygonFactoryAddress,
		},
		"keeper": map[string]any{
			"members":   node.GetKeepers(),
			"threshold": node.keeper.Genesis.Threshold,
		},
	})
}

func (node *Node) httpFavicon(w http.ResponseWriter, r *http.Request, params map[string]string) {
	w.Header().Set("Content-Type", "image/vnd.microsoft.icon")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(FAVICON)
}

func (node *Node) httpListChains(w http.ResponseWriter, r *http.Request, params map[string]string) {
	var cs []map[string]any
	for _, c := range []byte{common.SafeChainBitcoin, common.SafeChainLitecoin, common.SafeChainPolygon, common.SafeChainEthereum} {
		info, err := node.keeperStore.ReadLatestNetworkInfo(r.Context(), c, time.Now())
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		if info == nil {
			continue
		}
		ckp, err := node.readDepositCheckpoint(r.Context(), c)
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		plan, err := node.keeperStore.ReadLatestOperationParams(r.Context(), c, time.Now())
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		if plan == nil {
			continue
		}
		id := common.SafeChainAssetId(c)
		head := make(map[string]any)
		head["id"] = info.RequestId
		head["height"] = info.Height
		head["fee"] = info.Fee
		head["hash"] = info.Hash
		head["created_at"] = info.CreatedAt
		chain := make(map[string]any)
		chain["id"] = id
		chain["chain"] = c
		chain["head"] = head
		chain["deposit"] = map[string]any{
			"checkpoint": ckp,
		}
		chain["params"] = map[string]any{
			"operation": map[string]any{
				"asset": plan.OperationPriceAsset,
				"price": plan.OperationPriceAmount.String(),
			},
			"transaction": map[string]any{
				"minimum": plan.TransactionMinimum.String(),
			},
		}
		switch c {
		case common.SafeChainBitcoin, common.SafeChainLitecoin:
			c, s, err := node.readChainAccountantBalance(r.Context(), int(c))
			if err != nil {
				common.RenderError(w, r, err)
				return
			}
			outputs := make(map[string]any)
			outputs["count"] = c
			outputs["satoshi"] = s
			accountant := make(map[string]any)
			accountant["outputs"] = outputs
			chain["accountant"] = accountant
		case common.SafeChainEthereum, common.SafeChainPolygon:
			addr, err := ethereum.PrivToAddress(node.conf.EVMKey)
			if err != nil {
				common.RenderError(w, r, err)
				return
			}
			chain["sender"] = addr
		}
		cs = append(cs, chain)
	}
	common.RenderJSON(w, r, http.StatusOK, cs)
}

func (node *Node) httpListSigners(w http.ResponseWriter, r *http.Request, params map[string]string) {
	node.httpListNodes(w, r, NodeTypeSigner)
}

func (node *Node) httpListKeepers(w http.ResponseWriter, r *http.Request, params map[string]string) {
	node.httpListNodes(w, r, NodeTypeKeeper)
}

func (node *Node) httpListNodes(w http.ResponseWriter, r *http.Request, typ string) {
	switch typ {
	case NodeTypeKeeper, NodeTypeSigner:
	default:
		panic(typ)
	}
	nss, err := node.store.ListNodeStats(r.Context(), typ)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	var ns []map[string]any
	for _, n := range nss {
		stats, err := n.getStats()
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		mp := map[string]any{
			"id":         n.AppId,
			"type":       n.Type,
			"app":        stats.App,
			"mtg":        stats.MTG,
			"runtime":    stats.Runtime,
			"group":      stats.Group,
			"updated_at": n.UpdatedAt,
		}
		ns = append(ns, mp)
	}
	common.RenderJSON(w, r, http.StatusOK, ns)
}

func (node *Node) httpListDeposits(w http.ResponseWriter, r *http.Request, params map[string]string) {
	holder := r.URL.Query().Get("holder")
	chain, _ := strconv.ParseInt(r.URL.Query().Get("chain"), 10, 32)
	if chain == 0 {
		common.RenderJSON(w, r, http.StatusBadRequest, map[string]any{"error": "chain"})
		return
	}
	offset, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	deposits, err := node.store.ListDeposits(r.Context(), int(chain), holder, 0, offset)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	sent, err := node.store.QueryDepositSentHashes(r.Context(), deposits)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}

	common.RenderJSON(w, r, http.StatusOK, node.viewDeposits(r.Context(), deposits, sent))
}

func (node *Node) httpListPendingDeposits(w http.ResponseWriter, r *http.Request, params map[string]string) {
	chain, err := strconv.ParseUint(r.URL.Query().Get("chain"), 10, 8)
	if err != nil {
		common.RenderJSON(w, r, http.StatusBadRequest, map[string]any{"error": "chain"})
		return
	}
	switch byte(chain) {
	case common.SafeChainBitcoin, common.SafeChainLitecoin, common.SafeChainEthereum, common.SafeChainPolygon:
	default:
		common.RenderJSON(w, r, http.StatusBadRequest, map[string]any{"error": "chain"})
		return
	}
	deposits, err := node.readPendingDeposits(r.Context(), byte(chain), r.URL.Query().Get("holder"))
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	common.RenderJSON(w, r, http.StatusOK, deposits)
}

func (node *Node) httpListRecoveries(w http.ResponseWriter, r *http.Request, params map[string]string) {
	offset, _ := strconv.ParseInt(r.URL.Query().Get("offset"), 10, 64)
	rs, err := node.store.ListInitialRecoveries(r.Context(), offset)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}

	common.RenderJSON(w, r, http.StatusOK, node.viewRecoveries(r.Context(), rs))
}

func (node *Node) httpGetRecovery(w http.ResponseWriter, r *http.Request, params map[string]string) {
	recovery, err := node.store.ReadRecoveryByHash(r.Context(), params["id"])
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if recovery == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "recovery"})
		return
	}
	safe, err := node.keeperStore.ReadSafeByAddress(r.Context(), recovery.Address)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if safe == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "safe"})
		return
	}

	resp := map[string]any{
		"address":    recovery.Address,
		"chain":      recovery.Chain,
		"holder":     recovery.Holder,
		"observer":   recovery.Observer,
		"raw":        recovery.RawTransaction,
		"hash":       recovery.TransactionHash,
		"state":      recovery.getState(),
		"created_at": recovery.CreatedAt,
		"updated_at": recovery.UpdatedAt,
	}

	approval, err := node.store.ReadTransactionApproval(r.Context(), recovery.TransactionHash)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if approval != nil && approval.SpentRaw.Valid {
		resp["hash"] = approval.SpentHash.String
		resp["raw"] = approval.SpentRaw.String
		resp["state"] = "spent"
	}

	common.RenderJSON(w, r, http.StatusOK, resp)
}

func (node *Node) httpGetAccount(w http.ResponseWriter, r *http.Request, params map[string]string) {
	safe, req, err := node.readSafeProposalOrRequest(r.Context(), params["id"])
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if req != nil && req.State == common.RequestStateFailed {
		common.RenderJSON(w, r, http.StatusOK, map[string]any{
			"id":    req.Id,
			"state": common.StateName(int(req.State)),
		})
		return
	}
	if safe == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "safe"})
		return
	}
	proposed, err := node.store.CheckAccountProposed(r.Context(), safe.Address)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if !proposed {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "proposed"})
		return
	}

	node.renderAccount(r.Context(), w, r, safe)
}

func (node *Node) httpListInheritances(w http.ResponseWriter, r *http.Request, params map[string]string) {
	safe, req, err := node.readSafeProposalOrRequest(r.Context(), params["id"])
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if req != nil && req.State == common.RequestStateFailed {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "failed"})
		return
	}
	if safe == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "safe"})
		return
	}
	proposed, err := node.store.CheckAccountProposed(r.Context(), safe.Address)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if !proposed {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "proposed"})
		return
	}

	locks, err := node.keeperStore.ListInheritanceLocksByHolder(r.Context(), safe.Holder)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	ls := make([]map[string]any, len(locks))
	for i, lock := range locks {
		var status string
		switch lock.State {
		case common.RequestStateDone:
			status = "active"
		case common.RequestStateFailed:
			status = "revoked"
		case common.RequestStateInitial:
			status = "initial"
		default:
			panic(lock.LockId)
		}
		ls[i] = map[string]any{
			"lock_id":    lock.LockId,
			"request_id": lock.RequestId,
			"hash":       lock.Hash,
			"holder":     lock.Holder,
			"address":    lock.Address,
			"chain":      lock.Chain,
			"duration":   lock.Duration / time.Hour,
			"state":      status,
			"created_at": lock.CreatedAt,
			"updated_at": lock.UpdatedAt,
		}
	}
	common.RenderJSON(w, r, http.StatusOK, ls)
}

func (node *Node) httpApproveAccount(w http.ResponseWriter, r *http.Request, params map[string]string) {
	var body struct {
		Action    string `json:"action"`
		Address   string `json:"address"`
		Signature string `json:"signature"`
		Raw       string `json:"raw"`
		Hash      string `json:"hash"`
	}
	err := json.NewDecoder(r.Body).Decode(&body)
	if err != nil {
		common.RenderJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	safe, err := node.keeperStore.ReadSafeProposal(r.Context(), params["id"])
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if safe == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "safe"})
		return
	}
	if safe.Address != body.Address {
		common.RenderJSON(w, r, http.StatusBadRequest, map[string]any{"error": "address"})
		return
	}

	switch body.Action {
	case "approve":
		proposed, err := node.store.CheckAccountProposed(r.Context(), safe.Address)
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		if !proposed {
			common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "proposed"})
			return
		}
		err = node.httpApproveSafeAccount(r.Context(), body.Address, body.Signature)
		if err != nil {
			common.RenderJSON(w, r, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
			return
		}
	case "close":
		err = node.httpCreateSafeAccountRecoveryRequest(r.Context(), body.Address, body.Raw, body.Hash)
		if err != nil {
			common.RenderJSON(w, r, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
			return
		}
	default:
		common.RenderJSON(w, r, http.StatusUnprocessableEntity, map[string]any{"error": "action"})
		return
	}

	node.renderAccount(r.Context(), w, r, safe)
}

func (node *Node) httpSignRecovery(w http.ResponseWriter, r *http.Request, params map[string]string) {
	var body struct {
		Signature string `json:"signature"`
		Raw       string `json:"raw"`
		Hash      string `json:"hash"`
		Id        string `json:"id"`
		Action    string `json:"action"`
	}
	err := json.NewDecoder(r.Body).Decode(&body)
	if err != nil {
		common.RenderJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	safe, err := node.keeperStore.ReadSafeProposalByAddress(r.Context(), params["id"])
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if safe == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "safe"})
		return
	}
	if body.Hash == "" {
		common.RenderJSON(w, r, http.StatusNotAcceptable, map[string]any{"error": "hash"})
		return
	}

	switch body.Action {
	case "approve":
		if body.Raw == "" {
			common.RenderJSON(w, r, http.StatusNotAcceptable, map[string]any{"error": "raw"})
			return
		}
		err = node.httpSignAccountRecoveryRequest(r.Context(), safe.Address, body.Raw, body.Hash)
		if err != nil {
			common.RenderJSON(w, r, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
			return
		}
	case "close":
		if body.Id == "" {
			common.RenderJSON(w, r, http.StatusNotAcceptable, map[string]any{"error": "id"})
			return
		}
		if body.Signature == "" {
			common.RenderJSON(w, r, http.StatusNotAcceptable, map[string]any{"error": "signature"})
			return
		}
		err = node.httpCloseAccountRecoveryRequest(r.Context(), safe.Address, body.Id, body.Signature, body.Hash)
		if err != nil {
			common.RenderJSON(w, r, http.StatusUnprocessableEntity, map[string]any{"error": err.Error()})
			return
		}
	default:
		common.RenderJSON(w, r, http.StatusUnprocessableEntity, map[string]any{"error": "action"})
		return
	}

	node.renderAccount(r.Context(), w, r, safe)
}

func (node *Node) httpGetTransaction(w http.ResponseWriter, r *http.Request, params map[string]string) {
	tx, req, err := node.readTransactionOrRequest(r.Context(), params["id"])
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if req != nil && req.State == common.RequestStateFailed {
		common.RenderJSON(w, r, http.StatusOK, map[string]any{
			"id":    req.Id,
			"state": common.StateName(int(req.State)),
		})
		return
	}
	if tx == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "transaction"})
		return
	}
	approval, err := node.store.ReadTransactionApproval(r.Context(), tx.TransactionHash)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if approval == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "approval"})
		return
	}
	safe, err := node.keeperStore.ReadSafe(r.Context(), tx.Holder)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if safe == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "safe"})
		return
	}
	proposal, err := node.keeperStore.ReadSafeProposalByAddress(r.Context(), safe.Address)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if proposal == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "proposal"})
		return
	}
	stuck := node.isTxStuck(r.Context(), approval)
	collectedSigs, err := node.keeperStore.CountCollectedUniqueSignatures(r.Context(), tx.TransactionHash)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}

	data := map[string]any{
		"account_id":      proposal.RequestId,
		"account_address": safe.Address,
		"chain":           tx.Chain,
		"id":              tx.RequestId,
		"hash":            tx.TransactionHash,
		"raw":             approval.RawTransaction,
		"signers":         approval.Signers(r.Context(), node, safe),
		"signatures":      collectedSigs,
		"state":           common.StateName(int(approval.State)), // tx could be stuck of failed in observer, but be done in keeper
	}
	if approval.SpentRaw.Valid {
		data["hash"] = approval.SpentHash.String
		data["raw"] = approval.SpentRaw.String
		data["state"] = "spent"
	} else if stuck {
		data["state"] = "stuck"
	}
	common.RenderJSON(w, r, http.StatusOK, data)
}

func (node *Node) httpApproveTransaction(w http.ResponseWriter, r *http.Request, params map[string]string) {
	var body struct {
		Chain     int    `json:"chain"`
		Action    string `json:"action"`
		Raw       string `json:"raw"`
		Signature string `json:"signature"`
	}
	err := json.NewDecoder(r.Body).Decode(&body)
	if err != nil {
		common.RenderJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	tx, err := node.keeperStore.ReadTransactionByRequestId(r.Context(), params["id"])
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if tx == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "transaction"})
		return
	}
	if body.Chain != int(tx.Chain) {
		common.RenderJSON(w, r, http.StatusBadRequest, map[string]any{"error": "chain"})
		return
	}
	approval, err := node.store.ReadTransactionApproval(r.Context(), tx.TransactionHash)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if approval == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "approval"})
		return
	}
	if approval.State != common.RequestStateInitial {
		common.RenderJSON(w, r, http.StatusBadRequest, map[string]any{"error": "state"})
		return
	}
	safe, err := node.keeperStore.ReadSafe(r.Context(), tx.Holder)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if safe == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "safe"})
		return
	}

	switch body.Action {
	case "approve":
		if err := validateApprovalTransaction(tx, body.Raw); err != nil {
			common.RenderJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		err = node.httpApproveSafeTransaction(r.Context(), byte(body.Chain), body.Raw)
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
	case "revoke":
		err = node.httpRevokeSafeTransaction(r.Context(), byte(body.Chain), tx.TransactionHash, body.Signature)
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
	default:
		common.RenderJSON(w, r, http.StatusBadRequest, map[string]any{"error": "action"})
		return
	}
	approval, err = node.store.ReadTransactionApproval(r.Context(), tx.TransactionHash)
	if err != nil || approval == nil {
		common.RenderError(w, r, fmt.Errorf("read updated approval: %v", err))
		return
	}

	data := map[string]any{
		"chain":   tx.Chain,
		"id":      tx.RequestId,
		"hash":    tx.TransactionHash,
		"raw":     approval.RawTransaction,
		"signers": approval.Signers(r.Context(), node, safe),
		"state":   common.StateName(int(approval.State)),
	}
	if approval.SpentRaw.Valid {
		data["hash"] = approval.SpentHash.String
		data["raw"] = approval.SpentRaw.String
		data["state"] = "spent"
	}
	common.RenderJSON(w, r, http.StatusOK, data)
}

func validateApprovalTransaction(tx *store.Transaction, raw string) error {
	rb, err := hex.DecodeString(raw)
	if err != nil {
		return err
	}
	var hash string
	switch tx.Chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		psbt, err := bitcoin.UnmarshalPartiallySignedTransaction(rb)
		if err != nil {
			return err
		}
		hash = psbt.Hash()
	case common.SafeChainEthereum, common.SafeChainPolygon:
		st, err := ethereum.UnmarshalSafeTransaction(rb)
		if err != nil {
			return err
		}
		if !bytes.Equal(st.Message, st.GetTransactionHash()) {
			return fmt.Errorf("invalid transaction signing message")
		}
		hash = st.GetRequestHash(tx.RequestId)
		if st.RequestHash != hash {
			return fmt.Errorf("invalid transaction request hash")
		}
	default:
		return fmt.Errorf("invalid chain %d", tx.Chain)
	}
	if hash != tx.TransactionHash {
		return fmt.Errorf("transaction does not match the requested approval")
	}
	return nil
}

func (node *Node) httpCreateInheritanceTransaction(w http.ResponseWriter, r *http.Request, params map[string]string) {
	var body struct {
		Hash   string `json:"hash"`
		Raw    string `json:"raw"`
		Holder string `json:"holder"`
	}
	err := json.NewDecoder(r.Body).Decode(&body)
	if err != nil {
		common.RenderJSON(w, r, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	safe, err := node.keeperStore.ReadSafe(r.Context(), body.Holder)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if safe == nil {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "safe"})
		return
	}

	approval, err := node.httpCreateSafeInheritanceTransaction(r.Context(), safe, body.Hash, body.Raw)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	tx, err := node.keeperStore.ReadTransaction(r.Context(), approval.TransactionHash)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	state := common.RequestStateInitial
	if tx != nil {
		state = tx.State
	}

	data := map[string]any{
		"chain":   safe.Chain,
		"hash":    approval.TransactionHash,
		"raw":     approval.RawTransaction,
		"signers": approval.Signers(r.Context(), node, safe),
		"state":   common.StateName(state),
	}
	if approval.SpentRaw.Valid {
		data["hash"] = approval.SpentHash.String
		data["raw"] = approval.SpentRaw.String
		data["state"] = "spent"
	}
	common.RenderJSON(w, r, http.StatusOK, data)
}

func (node *Node) httpGetCustomKey(w http.ResponseWriter, r *http.Request, params map[string]string) {
	key, err := node.keeperStore.ReadKey(r.Context(), params["public"])
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	if key == nil || key.Role != common.RequestRoleObserver || key.Flags != common.RequestFlagCustomObserverKey {
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "key"})
		return
	}
	data := map[string]any{
		"id":         key.RequestId,
		"public":     key.Public,
		"curve":      key.Curve,
		"extra":      key.Extra,
		"holder":     key.Holder.String,
		"created_at": key.CreatedAt,
	}
	switch key.Role {
	case common.RequestRoleObserver:
		data["role"] = "observer"
	default:
		panic(key.Role)
	}
	common.RenderJSON(w, r, http.StatusOK, data)
}

func (node *Node) viewSafeXPubs(ctx context.Context, safe *store.SafeProposal) []string {
	pubs := make([]string, 2)
	for i, k := range []string{safe.Signer, safe.Observer} {
		key, _ := node.keeperStore.ReadKey(ctx, k)
		chainCode := common.DecodeHexOrPanic(key.Extra)
		xpub, pub, err := bitcoin.DeriveBIP32(key.Public, chainCode)
		if err != nil || pub != key.Public {
			panic(k)
		}
		finger := address.Hash160(common.DecodeHexOrPanic(key.Public))[:4]
		pubs[i] = fmt.Sprintf("[%x]%s", finger, xpub)
	}
	return pubs
}

func (node *Node) buildBitcoinWitnessAccountWithDerivation(ctx context.Context, safe *store.SafeProposal) (*bitcoin.WitnessScriptAccount, error) {
	sdk, err := node.deriveBIP32WithKeeperPath(ctx, safe.Signer, safe.Path)
	if err != nil {
		return nil, fmt.Errorf("bitcoin.DeriveBIP32(%s) => %v", safe.Signer, err)
	}
	odk, err := node.deriveBIP32WithKeeperPath(ctx, safe.Observer, safe.Path)
	if err != nil {
		return nil, fmt.Errorf("bitcoin.DeriveBIP32(%s) => %v", safe.Observer, err)
	}
	return bitcoin.BuildWitnessScriptAccount(safe.Holder, sdk, odk, safe.Timelock, safe.Chain)
}

func (node *Node) readChainAccountantBalance(ctx context.Context, chain int) (uint64, uint64, error) {
	query := "SELECT SUM(satoshi),COUNT(*) FROM bitcoin_outputs WHERE chain=? AND state=?"
	row := node.store.db.QueryRowContext(ctx, query, chain, common.RequestStateInitial)

	var count, satoshi sql.NullInt64
	err := row.Scan(&satoshi, &count)
	if err == sql.ErrNoRows {
		return 0, 0, nil
	}
	return uint64(count.Int64), uint64(satoshi.Int64), err
}

func (node *Node) readSafeProposalOrRequest(ctx context.Context, id string) (*store.SafeProposal, *common.Request, error) {
	sp, err := node.keeperStore.ReadSafeProposal(ctx, id)
	if err != nil || sp != nil {
		return sp, nil, err
	}
	req, err := node.keeperStore.ReadRequest(ctx, id)
	return nil, req, err
}

func (node *Node) readTransactionOrRequest(ctx context.Context, id string) (*store.Transaction, *common.Request, error) {
	tx, err := node.keeperStore.ReadTransactionByRequestId(ctx, id)
	if err != nil || tx != nil {
		return tx, nil, err
	}
	req, err := node.keeperStore.ReadRequest(ctx, id)
	return nil, req, err
}

func (node *Node) listAllBitcoinUTXOsForHolder(ctx context.Context, holder string) ([]*bitcoin.Input, error) {
	safe, err := node.keeperStore.ReadSafe(ctx, holder)
	if err != nil || safe == nil {
		return nil, err
	}
	return node.keeperStore.ListAllBitcoinUTXOsForHolder(ctx, holder)
}

func (node *Node) listPendingBitcoinUTXOsForHolder(ctx context.Context, holder string) ([]*bitcoin.Input, error) {
	safe, err := node.keeperStore.ReadSafe(ctx, holder)
	if err != nil || safe == nil {
		return nil, err
	}
	return node.keeperStore.ListPendingBitcoinUTXOsForHolder(ctx, holder)
}

func (node *Node) viewDeposits(ctx context.Context, deposits []*Deposit, sent map[string]string) []map[string]any {
	view := make([]map[string]any, 0)
	for _, d := range deposits {
		state := "done"
		if d.State == common.RequestStateInitial {
			state = "pending"
		}
		dm := map[string]any{
			"transaction_hash": d.TransactionHash,
			"output_index":     d.OutputIndex,
			"asset_id":         d.AssetId,
			"amount":           d.Amount,
			"sender":           d.Sender,
			"receiver":         d.Receiver,
			"sent_hash":        sent[d.TransactionHash],
			"chain":            d.Chain,
			"change":           false,
			"state":            state,
			"updated_at":       d.UpdatedAt,
			"created_at":       d.CreatedAt,
		}
		if dm["sent_hash"] == "" {
			dm["sent_hash"] = d.TransactionHash
		} else {
			switch d.Chain {
			case common.SafeChainBitcoin, common.SafeChainLitecoin:
				dm["change"] = node.bitcoinCheckDepositChange(ctx, d.TransactionHash, d.OutputIndex, sent[d.TransactionHash])
			}
		}
		view = append(view, dm)
	}
	return view
}

func (node *Node) viewRecoveries(_ context.Context, recoveries []*Recovery) []map[string]any {
	view := make([]map[string]any, 0)
	for _, r := range recoveries {
		rm := map[string]any{
			"address":    r.Address,
			"chain":      r.Chain,
			"holder":     r.Holder,
			"observer":   r.Observer,
			"raw":        r.RawTransaction,
			"hash":       r.TransactionHash,
			"state":      r.getState(),
			"created_at": r.CreatedAt,
			"updated_at": r.UpdatedAt,
		}
		view = append(view, rm)
	}
	return view
}

func viewOutputs(outputs []*bitcoin.Input) []*utxoView {
	view := make([]*utxoView, 0)
	for _, out := range outputs {
		view = append(view, &utxoView{
			TransactionHash: out.TransactionHash,
			OutputIndex:     out.Index,
			Satoshi:         out.Satoshi,
			Script:          hex.EncodeToString(out.Script),
			Sequence:        out.Sequence,
		})
	}
	return view
}

type AssetBalance struct {
	AssetAddress string `json:"asset_address"`
	Amount       string `json:"amount"`
	SafeAssetId  string `json:"safe_asset_id"`
}

func (node *Node) viewBalances(ctx context.Context, bs []*store.SafeBalance, txs []*store.Transaction) (map[string]*AssetBalance, map[string]*AssetBalance, error) {
	pendingBalances := viewPendingBalances(txs)

	assetBalance := make(map[string]*AssetBalance, 0)
	for _, b := range bs {
		amount := b.BigBalance()
		balance := pendingBalances[b.AssetId]
		if balance != nil {
			pending, _ := new(big.Int).SetString(balance.Amount, 10)
			amount = new(big.Int).Sub(amount, pending)
			pendingBalances[b.AssetId].SafeAssetId = b.SafeAssetId
		}

		asset, err := node.store.ReadAssetMeta(ctx, b.AssetId)
		if err != nil || asset == nil {
			return nil, nil, fmt.Errorf("store.ReadAssetMeta(%s) => %v %v", b.AssetId, asset, err)
		}
		amount = ethereum.NormalizeAmount(amount, int32(asset.Decimals))

		assetBalance[b.AssetId] = &AssetBalance{
			Amount:       amount.String(),
			AssetAddress: b.AssetAddress,
			SafeAssetId:  b.SafeAssetId,
		}
	}
	return assetBalance, pendingBalances, nil
}

func viewPendingBalances(txs []*store.Transaction) map[string]*AssetBalance {
	assetBalance := make(map[string]*AssetBalance)
	for _, tx := range txs {
		raw := common.DecodeHexOrPanic(tx.RawTransaction)
		st, _ := ethereum.UnmarshalSafeTransaction(raw)
		chainAssetId := ethereum.GetMixinChainID(int64(tx.Chain))

		outputs, _ := st.ExtractOutputs()
		for _, out := range outputs {
			assetId := chainAssetId
			if out.TokenAddress != ethereum.EthereumEmptyAddress {
				assetId = ethereum.GenerateAssetId(tx.Chain, out.TokenAddress)
			}
			amount := out.Amount
			if amount.Cmp(big.NewInt(0)) < 1 {
				continue
			}

			balance := assetBalance[assetId]
			if balance != nil {
				old, _ := new(big.Int).SetString(balance.Amount, 10)
				amount = new(big.Int).Add(amount, old)
			}
			assetBalance[assetId] = &AssetBalance{
				Amount:       amount.String(),
				AssetAddress: out.TokenAddress,
			}
		}
	}

	return assetBalance
}

func (node *Node) renderAccount(ctx context.Context, w http.ResponseWriter, r *http.Request, sp *store.SafeProposal) {
	safe, err := node.keeperStore.ReadSafeByAddress(ctx, sp.Address)
	if err != nil {
		common.RenderError(w, r, err)
		return
	}
	safeAssetId := ""
	if safe != nil {
		safeAssetId = safe.SafeAssetId
	}
	switch sp.Chain {
	case common.SafeChainBitcoin, common.SafeChainLitecoin:
		wsa, err := node.buildBitcoinWitnessAccountWithDerivation(r.Context(), sp)
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		if wsa.Address != sp.Address {
			common.RenderError(w, r, fmt.Errorf("buildBitcoinWitnessAccountWithDerivation(%v) => %v", sp, wsa))
			return
		}
		mainInputs, err := node.listAllBitcoinUTXOsForHolder(r.Context(), sp.Holder)
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		pendings, err := node.listPendingBitcoinUTXOsForHolder(r.Context(), sp.Holder)
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		changes, err := node.getPendingBitcoinChanges(ctx, safe, wsa)
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		common.RenderJSON(w, r, http.StatusOK, map[string]any{
			"chain":         sp.Chain,
			"id":            sp.RequestId,
			"address":       sp.Address,
			"outputs":       viewOutputs(mainInputs),
			"pendings":      viewOutputs(pendings),
			"changes":       changes,
			"script":        hex.EncodeToString(wsa.Script),
			"keys":          node.viewSafeXPubs(r.Context(), sp),
			"safe_asset_id": safeAssetId,
			"state":         getSafeStatus(sp, safe, nil),
		})
	case common.SafeChainPolygon, common.SafeChainEthereum:
		balances, err := node.keeperStore.ReadAllEthereumTokenBalances(r.Context(), sp.Address)
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		pendings, err := node.keeperStore.ReadUnfinishedTransactionsByHolder(r.Context(), sp.Holder)
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		nonce := 0
		if safe != nil {
			nonce = int(safe.Nonce)
		}
		bs, ps, err := node.viewBalances(ctx, balances, pendings)
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		account, err := node.store.ReadAccount(ctx, sp.Address)
		if err != nil {
			common.RenderError(w, r, err)
			return
		}
		common.RenderJSON(w, r, http.StatusOK, map[string]any{
			"chain":                sp.Chain,
			"id":                   sp.RequestId,
			"address":              sp.Address,
			"balances":             bs,
			"pending_balances":     ps,
			"proposed_at":          sp.CreatedAt.UTC(),
			"evm_atomic_deploy_at": node.evmAtomicDeployAt,
			"nonce":                nonce,
			"keys":                 node.viewSafeXPubs(r.Context(), sp),
			"safe_asset_id":        safeAssetId,
			"state":                getSafeStatus(sp, safe, account),
		})
	default:
		common.RenderJSON(w, r, http.StatusNotFound, map[string]any{"error": "chain"})
	}
}

func (node *Node) getPendingBitcoinChanges(ctx context.Context, safe *store.Safe, wsa *bitcoin.WitnessScriptAccount) ([]*utxoView, error) {
	view := make([]*utxoView, 0)
	if safe == nil {
		return view, nil
	}
	tx, err := node.keeperStore.ReadLatestTransactionByHolder(ctx, safe.Holder)
	if err != nil || tx == nil {
		return view, err
	}
	switch tx.State {
	// the outputs used by unfinished tx would show in pending field
	case common.RequestStateDone:
	default:
		return view, nil
	}
	otx, err := node.store.ReadTransactionApproval(ctx, tx.TransactionHash)
	if err != nil || otx == nil {
		return nil, fmt.Errorf("store.ReadTransactionApproval(%s) => %v %v", tx.TransactionHash, otx, err)
	}

	script, err := bitcoin.ParseAddress(safe.Address, safe.Chain)
	if err != nil {
		panic(err)
	}
	psbt, _ := bitcoin.UnmarshalPartiallySignedTransaction(common.DecodeHexOrPanic(tx.RawTransaction))
	for index, out := range psbt.UnsignedTx.TxOut {
		if out.Value == 0 || !bytes.Equal(out.PkScript, script) {
			continue
		}

		utxo, _, err := node.keeperStore.ReadBitcoinUTXO(ctx, otx.SpentHash.String, index)
		if err != nil {
			return nil, err
		}
		if utxo != nil {
			continue
		}
		view = append(view, &utxoView{
			TransactionHash: otx.SpentHash.String,
			OutputIndex:     uint32(index),
			Satoshi:         out.Value,
			Script:          hex.EncodeToString(wsa.Script),
			Sequence:        wsa.Sequence,
		})
	}
	return view, nil
}

type utxoView struct {
	TransactionHash string `json:"transaction_hash"`
	OutputIndex     uint32 `json:"output_index"`
	Satoshi         int64  `json:"satoshi"`
	Script          string `json:"script"`
	Sequence        uint32 `json:"sequence"`
}
