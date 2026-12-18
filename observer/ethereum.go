package observer

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/MixinNetwork/mixin/crypto"
	"github.com/MixinNetwork/mixin/logger"
	"github.com/MixinNetwork/safe/apps/ethereum"
	"github.com/MixinNetwork/safe/common"
	"github.com/MixinNetwork/safe/keeper"
	"github.com/MixinNetwork/safe/keeper/store"
	"github.com/MixinNetwork/safe/util"
	"github.com/gofrs/uuid/v5"
	"github.com/shopspring/decimal"
)

const ethereumKeygenRequestTimeKey = "ethereum-keygen-request-time"

var minimumEthereumDepositValueUSD = decimal.RequireFromString("0.1")

func checkEthereumDeposit(asset *Asset, amount, minimum decimal.Decimal) bool {
	if !checkGoodAsset(asset) || amount.Cmp(minimum) < 0 {
		return false
	}
	price := decimal.RequireFromString(asset.PriceUSD)
	return amount.Mul(price).Cmp(minimumEthereumDepositValueUSD) >= 0
}

func validateObserverEthereumSweep(safe *store.Safe, transaction *ethereum.SafeTransaction, requestID, transactionHash, destination string, balances map[string]*store.SafeBalance) ([]*ethereum.Output, error) {
	expectedBalances := make(map[string]*big.Int, len(balances))
	for _, balance := range balances {
		expectedBalances[balance.AssetAddress] = new(big.Int).Set(balance.BigBalance())
	}
	return ethereum.ValidateSweepTransaction(transaction, ethereum.SweepValidation{
		SafeAddress:        safe.Address,
		ChainID:            ethereum.GetEvmChainID(int64(safe.Chain)),
		Nonce:              big.NewInt(safe.Nonce),
		RequestID:          requestID,
		TransactionHash:    transactionHash,
		Balances:           expectedBalances,
		AllowedDestination: destination,
	})
}

func (node *Node) deployEthereumGnosisSafeAccount(ctx context.Context, data []byte) error {
	logger.Printf("node.deployEthereumGnosisSafeAccount(%x)", data)
	gs, err := ethereum.UnmarshalGnosisSafe(data)
	if err != nil {
		return fmt.Errorf("ethereum.UnmarshalGnosisSafe(%x) => %v", data, err)
	}
	safe, err := node.keeperStore.ReadSafeByAddress(ctx, gs.Address)
	if err != nil || safe == nil || safe.State != common.RequestStateDone {
		return fmt.Errorf("keeperStore.ReadSafeByAddress(%s) => %v %v", gs.Address, safe, err)
	}
	if !bytes.Equal(safe.Extra, data) {
		return fmt.Errorf("inconsistent keeper response for safe %s", gs.Address)
	}
	rpc, ethereumAssetId, _ := node.ethereumParams(safe.Chain)
	_, err = node.checkOrDeployKeeperBond(ctx, safe.Chain, ethereumAssetId, "", safe.Holder, safe.Address)
	logger.Printf("node.checkOrDeployKeeperBond(%s, %s) => %v", ethereumAssetId, safe.Holder, err)
	if err != nil {
		return err
	}
	if gs.Version == ethereum.SafeVersionAtomic {
		account, err := node.store.ReadAccount(ctx, safe.Address)
		if err != nil {
			return err
		}
		if account == nil {
			return fmt.Errorf("missing atomic account %s", safe.Address)
		}
		if account.DeployedAt.Valid {
			return nil
		}
		err = ethereum.GetOrDeployAtomicSafe(ctx, rpc, node.conf.EVMKey, safe.Holder, safe.Signer, safe.Observer, safe.Address, safe.Timelock, safe.Chain)
		if err != nil {
			return err
		}
		return node.store.MarkAccountDeployed(ctx, safe.Address)
	}

	tx, err := node.keeperStore.ReadTransaction(ctx, gs.RequestHash)
	if err != nil || tx == nil {
		return fmt.Errorf("keeperStore.ReadTransaction(%s) => %v %v", gs.RequestHash, tx, err)
	}
	raw, err := hex.DecodeString(tx.RawTransaction)
	if err != nil {
		return err
	}
	t, err := ethereum.UnmarshalSafeTransaction(raw)
	logger.Printf("ethereum.UnmarshalSafeTransaction(%s) => %v %v", tx.RawTransaction, t, err)
	if err != nil {
		return err
	}
	owners, pubs := ethereum.GetSortedSafeOwners(safe.Holder, safe.Signer, safe.Observer)
	logger.Printf("ethereum.GetSortedSafeOwners(%s, %s, %s) => %v %v", safe.Holder, safe.Signer, safe.Observer, owners, pubs)
	var index int64
	for i, pub := range pubs {
		if pub == safe.Observer {
			index = int64(i)
		}
	}
	timelock := int64(safe.Timelock / time.Hour)
	chainId := ethereum.GetEvmChainID(int64(safe.Chain))
	sa, err := ethereum.GetOrDeploySafeAccount(ctx, rpc, node.conf.EVMKey, chainId, owners, 2, timelock, index, t)
	logger.Printf("ethereum.GetOrDeploySafeAccount(%s, %d, %v, %d, %d, %v) => %s %v", rpc, chainId, owners, 2, timelock, t, sa, err)
	if err != nil {
		return err
	}
	err = node.store.MarkAccountDeployed(ctx, safe.Address)
	logger.Printf("store.MarkAccountDeployed(%s) => %v", safe.Address, err)
	return err
}

func (node *Node) ethereumParams(chain byte) (string, string, ChainParams) {
	switch chain {
	case common.SafeChainEthereum:
		return node.conf.EthereumRPC, common.SafeEthereumChainId, node.conf.Ethereum
	case common.SafeChainPolygon:
		return node.conf.PolygonRPC, common.SafePolygonChainId, node.conf.Polygon
	default:
		panic(chain)
	}
}

func (node *Node) ethereumNetworkInfoLoop(ctx context.Context, chain byte) {
	rpc, chainId, _ := node.ethereumParams(chain)

	for {
		time.Sleep(depositNetworkInfoDelay)
		height, err := ethereum.RPCGetBlockHeight(ctx, rpc)
		if err != nil {
			logger.Printf("ethereum.RPCGetBlockHeight(%d) => %v", chain, err)
			continue
		}
		delay := node.getChainFinalizationDelay(chain)
		if delay > height || delay < 1 {
			panic(delay)
		}
		height = height + 1 - delay
		info, err := node.keeperStore.ReadLatestNetworkInfo(ctx, chain, time.Now())
		if err != nil {
			panic(err)
		}
		if info != nil && info.Height > uint64(height) {
			logger.Printf("node.keeperStore.ReadLatestNetworkInfo(%d) => %v %d", chain, info, height)
			continue
		}
		gasPrice, err := ethereum.RPCGetGasPrice(ctx, rpc)
		if err != nil {
			logger.Printf("ethereum.RPCGetGasPrice(%d) => %v", chain, err)
			continue
		}
		block, err := ethereum.RPCGetBlockByHeight(ctx, rpc, height)
		if err != nil || block == nil {
			logger.Printf("ethereum.RPCGetBlockHash(%d, %d) => %v %v", chain, height, block, err)
			continue
		}
		hash, err := crypto.HashFromString(block.Hash[2:])
		if err != nil {
			panic(err)
		}
		extra := []byte{chain}
		extra = binary.BigEndian.AppendUint64(extra, gasPrice.Uint64())
		extra = binary.BigEndian.AppendUint64(extra, uint64(height))
		extra = append(extra, hash[:]...)
		id := common.UniqueId(chainId, fmt.Sprintf("%s:%d", block.Hash, height))
		id = common.UniqueId(id, fmt.Sprintf("%d:%d", time.Now().UnixNano(), gasPrice.Uint64()))
		logger.Printf("node.ethereumNetworkInfoLoop(%d) => %d %d %s %s", chain, height, gasPrice.Uint64(), block.Hash, id)

		dummy := node.bitcoinDummyHolder()
		action := common.ActionObserverUpdateNetworkStatus
		err = node.sendKeeperResponse(ctx, dummy, byte(action), chain, id, extra)
		logger.Verbosef("node.sendKeeperResponse(%d, %s, %x) => %v", chain, id, extra, err)
	}
}

func (node *Node) processEthereumRPCBlock(ctx context.Context, num int64, chain byte) error {
	key := fmt.Sprintf("block:%d:%d", chain, num)
	val, err := node.store.ReadCache(ctx, key, cacheTTL)
	if err != nil || val != "" {
		return err
	}

	err = node.doProcessEthereumRPCBlock(ctx, num, chain)
	if err != nil {
		return err
	}

	return node.store.WriteCache(ctx, key, "processed")
}

func (node *Node) doProcessEthereumRPCBlock(ctx context.Context, num int64, chain byte) error {
	rpc, ethAssetId, _ := node.ethereumParams(chain)
	blockTraces, err := ethereum.RPCDebugTraceBlockByNumber(ctx, rpc, num)
	if err != nil {
		return err
	}
	if len(blockTraces) == 0 {
		return nil
	}
	block, err := ethereum.RPCGetBlockWithTransactions(ctx, rpc, num)
	if err != nil {
		return err
	}
	erc20Transfers, err := ethereum.GetERC20TransferLogFromBlock(ctx, rpc, int64(chain), num)
	if err != nil {
		return err
	}
	transfers := ethereum.LoopBlockTraces(chain, ethAssetId, blockTraces, block)
	transfers = append(transfers, erc20Transfers...)

	return node.ethereumProcessBlock(ctx, chain, block, transfers)
}

func (node *Node) ethereumWritePendingDeposit(ctx context.Context, transfer *ethereum.Transfer, chain byte) error {
	rpc, chainAssetId, params := node.ethereumParams(chain)
	minimum := decimal.RequireFromString(params.TransactionMinimum)
	old, err := node.keeperStore.ReadDeposit(ctx, transfer.Hash, transfer.Index)
	logger.Printf("keeperStore.ReadDeposit(%s, %d, %s, %s) => %v %v", transfer.Hash, transfer.Index, transfer.AssetId, transfer.Receiver, old, err)
	if err != nil {
		return fmt.Errorf("keeperStore.ReadDeposit(%s, %d, %s, %s) => %v %v", transfer.Hash, transfer.Index, transfer.AssetId, transfer.Receiver, old, err)
	} else if old != nil {
		return nil
	}
	safe, err := node.keeperStore.ReadSafeByAddress(ctx, transfer.Receiver)
	logger.Printf("keeperStore.ReadSafeByAddress(%s, %s) => %v %v", transfer.Hash, transfer.Receiver, safe, err)
	if err != nil {
		return fmt.Errorf("keeperStore.ReadSafeByAddress(%s) => %v", transfer.Receiver, err)
	} else if safe == nil || safe.Chain != chain {
		return nil
	}

	sbm, err := node.keeperStore.ReadPositiveEthereumTokenBalancesMap(ctx, safe.Address)
	logger.Verbosef("keeperStore.ReadPositiveEthereumTokenBalancesMap(%s) => %d %v", safe.Address, len(sbm), err)
	if err != nil || len(sbm) >= ethereum.MaxAssetsCount/2 {
		return err
	}

	asset, err := node.fetchMixinAsset(ctx, transfer.AssetId)
	logger.Printf("node.fetchMixinAsset(%s, %s) => %v %v", transfer.Hash, transfer.AssetId, asset, err)
	if err != nil || asset == nil {
		return err
	}
	if !checkGoodAsset(asset) {
		return nil
	}

	var amount decimal.Decimal
	switch transfer.AssetId {
	case chainAssetId:
		amount = decimal.NewFromBigInt(transfer.Value, -ethereum.ValuePrecision)
	default:
		asset, err := ethereum.FetchAsset(ctx, chain, rpc, transfer.TokenAddress)
		logger.Printf("ethereum.FetchAsset(%s, %s) => %v %v", transfer.Hash, transfer.TokenAddress, asset, err)
		if err != nil {
			return nil
		}
		amount = decimal.NewFromBigInt(transfer.Value, -int32(asset.Decimals))
	}
	amount = amount.RoundFloor(8)
	if !checkEthereumDeposit(asset, amount, minimum) {
		return nil
	}

	_, err = node.checkOrDeployKeeperBond(ctx, safe.Chain, transfer.AssetId, transfer.TokenAddress, safe.Holder, safe.Address)
	if err != nil {
		return fmt.Errorf("node.checkOrDeployKeeperBond(%s) => %v", safe.Holder, err)
	}

	id := common.UniqueId(transfer.AssetId, safe.Holder)
	id = common.UniqueId(id, fmt.Sprintf("%s:%d", transfer.Hash, transfer.Index))
	createdAt := time.Now().UTC()
	deposit := &Deposit{
		TransactionHash: transfer.Hash,
		OutputIndex:     transfer.Index,
		AssetId:         transfer.AssetId,
		AssetAddress:    transfer.TokenAddress,
		Amount:          amount.String(),
		Receiver:        transfer.Receiver,
		Sender:          transfer.Sender,
		Holder:          safe.Holder,
		Category:        common.ActionObserverHolderDeposit,
		State:           common.RequestStateInitial,
		Chain:           chain,
		RequestId:       id,
		CreatedAt:       createdAt,
		UpdatedAt:       createdAt,
	}

	err = node.store.WritePendingDepositIfNotExists(ctx, deposit)
	if err != nil {
		return fmt.Errorf("store.WritePendingDeposit(%v) => %v", deposit, err)
	}
	return nil
}

func (node *Node) ethereumConfirmPendingDeposit(ctx context.Context, deposit *Deposit) error {
	rpc, ethereumAssetId, _ := node.ethereumParams(deposit.Chain)

	asset, err := node.store.ReadAssetMeta(ctx, deposit.AssetId)
	if err != nil || asset == nil {
		return err
	}
	safe, err := node.keeperStore.ReadSafe(ctx, deposit.Holder)
	if err != nil || safe == nil {
		return err
	}
	account, err := node.store.ReadAccount(ctx, safe.Address)
	if err != nil || account == nil || !account.DeployedAt.Valid {
		return err
	}
	bonded, err := node.checkOrDeployKeeperBond(ctx, deposit.Chain, deposit.AssetId, asset.AssetKey, deposit.Holder, safe.Address)
	if err != nil {
		return fmt.Errorf("node.checkOrDeployKeeperBond(%s) => %v", deposit.Holder, err)
	} else if !bonded {
		return nil
	}
	decimals := int32(ethereum.ValuePrecision)
	switch asset.AssetId {
	case ethereumAssetId:
	default:
		decimals = int32(asset.Decimals)
	}

	info, err := node.keeperStore.ReadLatestNetworkInfo(ctx, deposit.Chain, time.Now())
	if err != nil {
		return fmt.Errorf("keeperStore.ReadLatestNetworkInfo(%d) => %v", deposit.Chain, err)
	} else if info == nil {
		return nil
	}
	if info.CreatedAt.After(time.Now()) {
		panic(fmt.Errorf("malicious ethereum network info %v", info))
	}

	match, etx, err := ethereum.VerifyDeposit(ctx, deposit.Chain, rpc, deposit.TransactionHash, ethereumAssetId, deposit.AssetAddress, deposit.Receiver, decimals, deposit.OutputIndex, ethereum.ParseAmount(deposit.Amount, decimals))
	logger.Printf("ethereum.VerifyDeposit(%d, %s, %d) => %v %v %v",
		deposit.Chain, deposit.TransactionHash, deposit.OutputIndex, match, etx, err)
	if err != nil {
		panic(err)
	}
	if match == nil {
		panic(fmt.Errorf("malicious ethereum deposit %s", deposit.TransactionHash))
	}
	if etx.BlockHeight < 1 {
		return nil
	}
	confirmations := info.Height - etx.BlockHeight + 1
	if info.Height < etx.BlockHeight {
		confirmations = 0
	}
	if !ethereum.CheckFinalization(confirmations, deposit.Chain) {
		return nil
	}

	return node.sendKeeperDepositTransaction(ctx, deposit, decimals)
}

func (node *Node) sendKeeperDepositTransaction(ctx context.Context, deposit *Deposit, decimals int32) error {
	request, err := node.keeperStore.ReadRequest(ctx, deposit.RequestId)
	logger.Printf("node.sendKeeperDepositTransaction(%v) => %v %v", deposit, request, err)
	if err != nil {
		return err
	}
	if request == nil {
		pending, err := node.store.CheckUnconfirmedDepositsForAssetAndHolder(ctx, deposit.Holder, deposit.AssetId, deposit.CreatedAt)
		logger.Printf("store.CheckUnconfirmedDepositsForAssetAndHolder(%v) => %t %v", deposit, pending, err)
		if err != nil {
			return fmt.Errorf("store.CheckUnconfirmedDepositsForAssetAndHolder(%s %s) => %v", deposit.Holder, deposit.AssetId, err)
		} else if pending {
			return nil
		}
		_, bond, _, err := node.fetchBondAsset(ctx, deposit.Chain, deposit.AssetId, "", deposit.Holder, deposit.Receiver)
		if err != nil {
			return fmt.Errorf("node.fetchBondAsset(%s, %s) => %v", deposit.AssetId, deposit.Holder, err)
		}
		sufficient, err := node.checkKeeperHasSufficientBond(ctx, bond.AssetId, deposit)
		logger.Printf("node.checkKeeperHasSufficientBond(%v) => %s %v %v", deposit, bond.AssetId, sufficient, err)
		if err != nil {
			return fmt.Errorf("node.checkKeeperHasSufficientBond(%s %s) => %v", bond.AssetId, deposit.Amount, err)
		} else if !sufficient {
			return nil
		}
		extra := deposit.encodeKeeperExtra(decimals)
		err = node.sendKeeperResponse(ctx, deposit.Holder, deposit.Category, deposit.Chain, deposit.RequestId, extra)
		if err != nil {
			return fmt.Errorf("node.sendKeeperResponse(%s) => %v", deposit.RequestId, err)
		}
		return nil
	}
	switch request.State {
	case common.RequestStateInitial:
		return nil
	case common.RequestStateDone:
		err = node.store.ConfirmPendingDeposit(ctx, deposit.TransactionHash, deposit.OutputIndex, deposit.RequestId)
		if err != nil {
			return fmt.Errorf("store.ConfirmPendingDeposit(%v) => %v", deposit, err)
		}
	case common.RequestStateFailed:
		id := common.UniqueId(deposit.RequestId, "RETRY")
		err = node.store.UpdateDepositRequestId(ctx, deposit.TransactionHash, deposit.OutputIndex, deposit.RequestId, id)
		if err != nil {
			return fmt.Errorf("store.UpdateDepositRequestId(%v) => %v", deposit, err)
		}
	}
	return nil
}

func (node *Node) ethereumDepositConfirmLoop(ctx context.Context, chain byte) {
	for {
		time.Sleep(3 * time.Second)
		deposits, err := node.store.ListDeposits(ctx, int(chain), "", common.RequestStateInitial, 0)
		if err != nil {
			panic(err)
		}
		for _, d := range deposits {
			err := node.ethereumConfirmPendingDeposit(ctx, d)
			if err != nil {
				panic(err)
			}
		}
	}
}

func (node *Node) ethereumRPCBlocksLoop(ctx context.Context, chain byte) {
	rpc, _, _ := node.ethereumParams(chain)
	duration := 5 * time.Second
	switch chain {
	case ethereum.ChainPolygon:
		duration = 2 * time.Second
	case ethereum.ChainEthereum:
	}

	for {
		time.Sleep(time.Second)
		checkpoint, err := node.readDepositCheckpoint(ctx, chain)
		if err != nil {
			panic(err)
		}
		height, err := ethereum.RPCGetBlockHeight(ctx, rpc)
		if err != nil {
			logger.Printf("node.RPCGetBlockHeight(%d) => %v", chain, err)
			continue
		}
		logger.Printf("node.ethereumReadDepositCheckpoint(%d) => %d %d", chain, checkpoint, height)
		delay := node.getChainFinalizationDelay(chain)
		if checkpoint+delay > height+1 {
			time.Sleep(duration)
			continue
		}
		batch := node.getChainBlockBatch(chain)

		var wg sync.WaitGroup
		for range batch {
			ckpt := checkpoint + 1
			if ckpt+delay > int64(height)+1 {
				break
			}
			checkpoint = ckpt
			wg.Go(func() {
				err := node.processEthereumRPCBlock(ctx, ckpt, chain)
				logger.Printf("node.processEthereumRPCBlock(%d, %d) => %v", chain, ckpt, err)
				if err != nil {
					panic(err)
				}
			})
		}
		wg.Wait()

		err = node.store.writeBlockCheckpoint(ctx, chain, checkpoint)
		if err != nil {
			panic(err)
		}
	}
}

func (node *Node) ethereumProcessBlock(ctx context.Context, chain byte, block *ethereum.RPCBlockWithTransactions, transfers []*ethereum.Transfer) error {
	rpc, _, _ := node.ethereumParams(chain)
	changes, err := node.parseEthereumBlockBalanceChanges(ctx, chain, transfers)
	logger.Printf("node.parseEthereumBlockBalanceChanges(%d, %d, %d) => %d %v", chain, block.Height, len(transfers), len(changes), err)
	if err != nil || len(changes) == 0 {
		return err
	}

	validChanges := []string{}
	for k, v := range changes {
		items := util.SplitIds(k, ":")
		if len(items) != 2 {
			panic(k)
		}
		address, tokenAddress := items[0], items[1]

		balancePrev, err := ethereum.RPCGetAssetBalanceAtBlock(ctx, rpc, address, tokenAddress, block.Height-1)
		if err != nil {
			return err
		}
		balanceNow, err := ethereum.RPCGetAssetBalanceAtBlock(ctx, rpc, address, tokenAddress, block.Height)
		if err != nil {
			return err
		}
		balanceAfterDeposit := new(big.Int).Add(balancePrev, v)
		if balanceNow.Cmp(balanceAfterDeposit) != 0 {
			logger.Printf("ethereum.RPCGetAssetBalanceAtBlock(%d, %d, %s, %s) => %s %s inconsistent",
				chain, block.Height, address, tokenAddress, balancePrev, balanceNow)
			continue
		}
		validChanges = append(validChanges, k)
	}

	for _, transfer := range transfers {
		key := fmt.Sprintf("%s:%s", transfer.Receiver, transfer.TokenAddress)
		if !slices.Contains(validChanges, key) {
			continue
		}
		err := node.ethereumWritePendingDeposit(ctx, transfer, chain)
		if err != nil {
			panic(err)
		}
	}
	return nil
}

func (node *Node) ethereumProcessTransaction(ctx context.Context, tx *ethereum.RPCTransaction, chain byte) error {
	rpc, ethereumAssetId, _ := node.ethereumParams(chain)
	traces, err := ethereum.RPCDebugTraceTransactionByHash(ctx, rpc, tx.Hash)
	if err != nil {
		return err
	}
	erc20Transfers, err := ethereum.GetERC20TransferLogFromBlock(ctx, rpc, int64(chain), int64(tx.BlockHeight))
	if err != nil {
		return err
	}
	transfers, _ := ethereum.LoopCalls(chain, ethereumAssetId, tx.Hash, traces, 0)
	transfers = append(transfers, erc20Transfers...)
	for _, transfer := range transfers {
		err := node.ethereumWritePendingDeposit(ctx, transfer, chain)
		if err != nil {
			panic(err)
		}
	}
	return nil
}

func (node *Node) parseEthereumBlockBalanceChanges(ctx context.Context, chain byte, ts []*ethereum.Transfer) (map[string]*big.Int, error) {
	changes := make(map[string]*big.Int)
	for _, t := range ts {
		if t.Receiver == ethereum.EthereumEmptyAddress {
			continue
		}
		safe, err := node.keeperStore.ReadSafeByAddress(ctx, t.Receiver)
		logger.Verbosef("keeperStore.ReadSafeByAddress(%s) => %v %v", t.Receiver, safe, err)
		if err != nil {
			return nil, fmt.Errorf("keeperStore.ReadSafeByAddress(%s) => %v %v", t.Receiver, safe, err)
		} else if safe == nil || safe.Chain != chain || safe.State != common.RequestStateDone {
			continue
		}
		old, err := node.keeperStore.ReadDeposit(ctx, t.Hash, t.Index)
		logger.Printf("keeperStore.ReadDeposit(%s, %d, %s, %s) => %v %v", t.Hash, t.Index, t.AssetId, t.Receiver, old, err)
		if err != nil {
			return nil, fmt.Errorf("keeperStore.ReadDeposit(%s, %d, %s, %s) => %v %v", t.Hash, t.Index, t.AssetId, t.Receiver, old, err)
		} else if old != nil {
			continue
		}

		key := fmt.Sprintf("%s:%s", t.Receiver, t.TokenAddress)
		total := changes[key]
		if total != nil {
			changes[key] = new(big.Int).Add(total, t.Value)
		} else {
			changes[key] = t.Value
		}
	}
	return changes, nil
}

func (node *Node) ethereumTransactionApprovalLoop(ctx context.Context, chain byte) {
	for {
		time.Sleep(3 * time.Second)
		approvals, err := node.store.ListPendingTransactionApprovals(ctx, chain)
		if err != nil {
			panic(err)
		}
		for _, approval := range approvals {
			err := node.sendToKeeperEthereumApproveTransaction(ctx, approval)
			logger.Verbosef("node.sendToKeeperEthereumApproveTransaction(%v) => %v", approval, err)
			if err != nil {
				panic(err)
			}
		}
	}
}

func (node *Node) sendToKeeperEthereumApproveTransaction(ctx context.Context, approval *Transaction) error {
	safe, err := node.keeperStore.ReadSafe(ctx, approval.Holder)
	logger.Printf("store.ReadSafe(%s) => %v %v", approval.Holder, safe, err)
	if err != nil {
		return err
	}
	if ethereum.CheckTransactionPartiallySignedBy(approval.RawTransaction, safe.Observer) {
		return node.sendToKeeperEthereumApproveRecoveryTransaction(ctx, approval)
	}
	return node.sendToKeeperEthereumApproveNormalTransaction(ctx, approval)
}

func (node *Node) sendToKeeperEthereumApproveNormalTransaction(ctx context.Context, approval *Transaction) error {
	signed, err := node.ethereumCheckKeeperSignedTransaction(ctx, approval)
	logger.Printf("node.ethereumCheckKeeperSignedTransaction(%v) => %t %v", approval, signed, err)
	if err != nil || signed {
		return err
	}
	if !ethereum.CheckTransactionPartiallySignedBy(approval.RawTransaction, approval.Holder) {
		panic(approval.RawTransaction)
	}

	rawId := common.UniqueId(approval.RawTransaction, approval.RawTransaction)
	raw := common.DecodeHexOrPanic(approval.RawTransaction)
	raw = append(uuid.Must(uuid.FromString(rawId)).Bytes(), raw...)
	raw = common.AESEncrypt(node.aesKey[:], raw, rawId)
	msg := base64.RawURLEncoding.EncodeToString(raw)
	traceId := common.UniqueId(msg, msg)
	ref, err := common.CreateObjectStorageUntilSufficient(ctx, node.wallet, node.mixin, nil, raw, traceId, node.safeUser())
	logger.Printf("common.CreateObjectStorageUntilSufficient(%s) => %s %v", traceId, ref, err)
	if err != nil {
		return err
	}

	tx, err := node.keeperStore.ReadTransaction(ctx, approval.TransactionHash)
	if err != nil {
		return err
	}
	id := common.UniqueId(approval.TransactionHash, approval.TransactionHash)
	rid := uuid.Must(uuid.FromString(tx.RequestId))
	extra := append(rid.Bytes(), ref[:]...)
	references := []crypto.Hash{ref}
	action := common.ActionEthereumSafeApproveTransaction
	err = node.sendKeeperResponseWithReferences(ctx, tx.Holder, byte(action), approval.Chain, id, extra, references)
	logger.Printf("node.sendKeeperResponseWithReferences(%s, %d, %s, %x, %s)", tx.Holder, action, id, extra, ref)
	if err != nil {
		return err
	}

	if time.Since(approval.UpdatedAt) < keeper.SafeSignatureTimeout {
		return nil
	}
	id = common.UniqueId(id, approval.UpdatedAt.String())
	err = node.sendKeeperResponseWithReferences(ctx, tx.Holder, byte(action), approval.Chain, id, extra, references)
	logger.Printf("node.sendKeeperResponseWithReferences(%s, %d, %s, %x, %s)", tx.Holder, action, id, extra, ref)
	if err != nil {
		return err
	}
	return node.store.UpdateTransactionApprovalRequestTime(ctx, approval.TransactionHash)
}

func (node *Node) sendToKeeperEthereumApproveRecoveryTransaction(ctx context.Context, approval *Transaction) error {
	r, err := node.store.ReadRecoveryByHash(ctx, approval.TransactionHash)
	if err != nil {
		return err
	}
	if r == nil {
		panic(fmt.Errorf("sendToKeeperEthereumApproveRecoveryTransaction => recovery not exists %s", approval.TransactionHash))
	}
	if r.IsInheritance {
		return node.sendToKeeperEthereumApproveInheritanceTransaction(ctx, approval)
	}

	signedRaw := common.DecodeHexOrPanic(approval.RawTransaction)
	st, err := ethereum.UnmarshalSafeTransaction(signedRaw)
	logger.Printf("ethereum.UnmarshalSafeTransaction(%s) => %v %v", approval.RawTransaction, st, err)
	if err != nil {
		return err
	}
	safe, err := node.keeperStore.ReadSafe(ctx, approval.Holder)
	logger.Printf("store.ReadSafe(%s) => %v %v", approval.Holder, safe, err)
	if err != nil {
		return err
	}
	signedByHolder := ethereum.CheckTransactionPartiallySignedBy(approval.RawTransaction, safe.Holder)

	var extra []byte
	switch {
	case signedByHolder:
		extra = uuid.Nil.Bytes()
	default:
		signed, err := node.ethereumCheckKeeperSignedTransaction(ctx, approval)
		logger.Printf("node.ethereumCheckKeeperSignedTransaction(%v) => %t %v", approval, signed, err)
		if err != nil || signed {
			return err
		}
		tx, err := node.keeperStore.ReadTransaction(ctx, approval.TransactionHash)
		logger.Verbosef("keeperStore.ReadTransaction(%s) => %v %v", approval.TransactionHash, tx, err)
		if err != nil || tx == nil {
			return err
		}
		extra = uuid.Must(uuid.FromString(tx.RequestId)).Bytes()
	}

	objectRaw := signedRaw
	rawId := common.UniqueId(approval.RawTransaction, approval.RawTransaction)
	objectRaw = append(uuid.Must(uuid.FromString(rawId)).Bytes(), objectRaw...)
	objectRaw = common.AESEncrypt(node.aesKey[:], objectRaw, rawId)
	msg := base64.RawURLEncoding.EncodeToString(objectRaw)
	traceId := common.UniqueId(msg, msg)
	ref, err := common.CreateObjectStorageUntilSufficient(ctx, node.wallet, node.mixin, nil, objectRaw, traceId, node.safeUser())
	logger.Printf("common.CreateObjectStorageUntilSufficient(%v) => %s %v", msg, ref, err)
	if err != nil {
		return err
	}
	id := common.UniqueId(approval.TransactionHash, ref.String())
	extra = append(extra, ref[:]...)
	action := common.ActionEthereumSafeCloseAccount
	references := []crypto.Hash{ref}
	err = node.sendKeeperResponseWithReferences(ctx, safe.Holder, byte(action), safe.Chain, id, extra, references)
	logger.Printf("node.sendKeeperResponseWithReferences(%s, %s, %x, %v) => %v", safe.Holder, id, extra, references, err)
	if err != nil {
		return err
	}

	if time.Since(approval.UpdatedAt) < keeper.SafeSignatureTimeout {
		return nil
	}
	id = common.UniqueId(id, approval.UpdatedAt.String())
	err = node.sendKeeperResponseWithReferences(ctx, safe.Holder, byte(action), approval.Chain, id, extra, references)
	logger.Printf("node.sendKeeperResponseWithReferences(%s, %d, %s, %x, %s)", safe.Holder, action, id, extra, ref)
	if err != nil {
		return err
	}
	return node.store.UpdateTransactionApprovalRequestTime(ctx, approval.TransactionHash)
}

func (node *Node) sendToKeeperEthereumApproveInheritanceTransaction(ctx context.Context, approval *Transaction) error {
	objectRaw := common.DecodeHexOrPanic(approval.RawTransaction)
	safe, err := node.keeperStore.ReadSafe(ctx, approval.Holder)
	logger.Printf("store.ReadSafe(%s) => %v %v", approval.Holder, safe, err)
	if err != nil {
		return err
	}
	lock, err := node.keeperStore.ReadActiveInheritanceLockByHolder(ctx, safe.Holder)
	if err != nil || lock == nil || lock.State != common.RequestStateDone {
		return fmt.Errorf("invalid inheritance lock: %v %v", lock, err)
	}

	rawId := common.UniqueId(approval.RawTransaction, approval.RawTransaction)
	objectRaw = append(uuid.Must(uuid.FromString(rawId)).Bytes(), objectRaw...)
	objectRaw = common.AESEncrypt(node.aesKey[:], objectRaw, rawId)
	msg := base64.RawURLEncoding.EncodeToString(objectRaw)
	traceId := common.UniqueId(msg, msg)
	ref, err := common.CreateObjectStorageUntilSufficient(ctx, node.wallet, node.mixin, nil, objectRaw, traceId, node.safeUser())
	logger.Printf("common.CreateObjectStorageUntilSufficient(%v) => %s %v", traceId, ref, err)
	if err != nil {
		return err
	}

	extra := ref[:]
	action := common.ActionEthereumSafeCloseAccountByInheritance
	references := []crypto.Hash{ref}
	id := common.UniqueId(lock.LockId, ref.String())
	err = node.sendKeeperResponseWithReferences(ctx, safe.Holder, byte(action), safe.Chain, id, extra, references)
	logger.Printf("node.sendKeeperResponseWithReferences(%s, %s, %x, %v) => %v", safe.Holder, id, extra, references, err)
	if err != nil {
		return err
	}

	if time.Since(approval.UpdatedAt) < keeper.SafeSignatureTimeout {
		return nil
	}
	id = common.UniqueId(id, approval.UpdatedAt.String())
	err = node.sendKeeperResponseWithReferences(ctx, safe.Holder, byte(action), approval.Chain, id, extra, references)
	logger.Printf("node.sendKeeperResponseWithReferences(%s, %d, %s, %x, %s)", safe.Holder, action, id, extra, ref)
	if err != nil {
		return err
	}
	return node.store.UpdateTransactionApprovalRequestTime(ctx, approval.TransactionHash)
}

func (node *Node) ethereumCheckKeeperSignedTransaction(ctx context.Context, approval *Transaction) (bool, error) {
	requests, err := node.keeperStore.ListAllSignaturesForTransaction(ctx, approval.TransactionHash, common.RequestStateDone)
	if err != nil {
		return false, err
	}
	if len(requests) != 1 {
		return false, err
	}
	sig := common.DecodeHexOrPanic(requests[0].Signature.String)
	if len(sig) < 32 {
		return false, nil
	}
	return true, nil
}

func (node *Node) httpCreateEthereumAccountRecoveryRequest(ctx context.Context, safe *store.Safe, raw, hash string) error {
	approval, err := node.store.ReadTransactionApproval(ctx, hash)
	logger.Verbosef("store.ReadTransactionApproval(%s) => %v %v", hash, approval, err)
	if err != nil {
		return err
	}
	count, err := node.store.CountUnfinishedTransactionApprovalsForHolder(ctx, safe.Holder)
	if err != nil {
		return err
	}

	rb, err := hex.DecodeString(raw)
	if err != nil {
		return err
	}
	st, err := ethereum.UnmarshalSafeTransaction(rb)
	logger.Printf("ethereum.UnmarshalSafeTransaction(%v) => %v %v", raw, st, err)
	if err != nil {
		return err
	}
	preliminaryOutputs, err := st.ExtractOutputs()
	if err != nil {
		return fmt.Errorf("invalid recovery outputs: %w", err)
	}
	if len(preliminaryOutputs) == 0 {
		return fmt.Errorf("empty recovery outputs")
	}
	keeperTransaction, err := node.keeperStore.ReadTransaction(ctx, hash)
	logger.Verbosef("keeperStore.ReadTransaction(%s) => %v %v", hash, keeperTransaction, err)
	if err != nil {
		return err
	}
	requestID := ethereum.GetRecoveryRequestId(safe.Address, preliminaryOutputs[0].Destination)
	if keeperTransaction != nil {
		requestID = keeperTransaction.RequestId
	}

	if approval != nil { // Close account with safeBTC
		if count != 1 {
			return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
		}

		if approval.State != common.RequestStateInitial {
			return nil
		}
		if approval.TransactionHash != hash {
			return nil
		}
		if approval.RawTransaction != raw {
			return nil
		}
		if ethereum.CheckTransactionPartiallySignedBy(approval.RawTransaction, approval.Holder) {
			return nil
		}

		if keeperTransaction == nil {
			return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
		}
	} else { // Close account with holder key
		if count != 0 {
			return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
		}

		if !ethereum.CheckTransactionPartiallySignedBy(raw, safe.Holder) {
			return nil
		}
	}

	rpc, _, _ := node.ethereumParams(safe.Chain)
	info, err := node.keeperStore.ReadLatestNetworkInfo(ctx, safe.Chain, time.Now())
	logger.Printf("store.ReadLatestNetworkInfo(%d) => %v %v", safe.Chain, info, err)
	if err != nil {
		return err
	}
	if info == nil {
		return nil
	}
	latest, err := ethereum.RPCGetBlock(ctx, rpc, info.Hash)
	logger.Printf("ethereum.RPCGetBlock(%s %s) => %v %v", rpc, info.Hash, latest, err)
	if err != nil {
		return err
	}
	latestTxTime, err := ethereum.GetSafeLastTxTime(ctx, st.ChainID, rpc, safe.Address)
	logger.Printf("ethereum.GetSafeLastTxTime(%s %s) => %v %v", rpc, safe.Address, latestTxTime, err)
	if err != nil {
		return err
	}
	if latestTxTime.Add(safe.Timelock + 1*time.Hour).After(latest.Time) {
		return fmt.Errorf("safe %s is locked", safe.Address)
	}

	sbm, err := node.keeperStore.ReadPositiveEthereumTokenBalancesMap(ctx, safe.Address)
	logger.Printf("store.ReadPositiveEthereumTokenBalancesMap(%s) => %v %v", safe.Address, sbm, err)
	if err != nil {
		return err
	}
	outputs, err := validateObserverEthereumSweep(safe, st, requestID, hash, "", sbm)
	logger.Printf("validateObserverEthereumSweep(%s, %s) => %d %v", safe.Address, hash, len(outputs), err)
	if err != nil {
		return err
	}

	if approval == nil {
		approval = &Transaction{
			TransactionHash: hash,
			RawTransaction:  raw,
			Chain:           safe.Chain,
			Holder:          safe.Holder,
			Signer:          safe.Signer,
			State:           common.RequestStateInitial,
			CreatedAt:       time.Now().UTC(),
			UpdatedAt:       time.Now().UTC(),
		}
	}

	r := &Recovery{
		Address:         safe.Address,
		Chain:           safe.Chain,
		Holder:          safe.Holder,
		Observer:        safe.Observer,
		RawTransaction:  raw,
		TransactionHash: hash,
		State:           common.RequestStateInitial,
		CreatedAt:       time.Now().UTC(),
		UpdatedAt:       time.Now().UTC(),
	}
	return node.store.WriteInitialRecoveryWithApproval(ctx, r, approval)
}

func (node *Node) httpSignEthereumAccountRecoveryRequest(ctx context.Context, safe *store.Safe, raw, hash string) error {
	approval, err := node.store.ReadTransactionApproval(ctx, hash)
	logger.Verbosef("store.ReadTransactionApproval(%s) => %v %v", hash, approval, err)
	if err != nil || approval == nil {
		return err
	}
	if approval.TransactionHash != hash {
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}
	if approval.State != common.RequestStateInitial {
		return nil
	}

	isHolderSigned := ethereum.CheckTransactionPartiallySignedBy(approval.RawTransaction, safe.Holder)

	rb, err := hex.DecodeString(approval.RawTransaction)
	if err != nil {
		return err
	}
	old, err := ethereum.UnmarshalSafeTransaction(rb)
	if err != nil {
		return err
	}
	rb, err = hex.DecodeString(raw)
	if err != nil {
		return err
	}
	st, err := ethereum.UnmarshalSafeTransaction(rb)
	if err != nil {
		return err
	}
	preliminaryOutputs, err := old.ExtractOutputs()
	if err != nil {
		return fmt.Errorf("invalid stored recovery outputs: %w", err)
	}
	if len(preliminaryOutputs) == 0 {
		return fmt.Errorf("empty stored recovery outputs")
	}
	keeperTransaction, err := node.keeperStore.ReadTransaction(ctx, hash)
	logger.Verbosef("keeperStore.ReadTransaction(%s) => %v %v", hash, keeperTransaction, err)
	if err != nil {
		return err
	}
	requestID := ethereum.GetRecoveryRequestId(safe.Address, preliminaryOutputs[0].Destination)
	if keeperTransaction != nil {
		requestID = keeperTransaction.RequestId
	}

	rpc, _, _ := node.ethereumParams(safe.Chain)
	info, err := node.keeperStore.ReadLatestNetworkInfo(ctx, safe.Chain, time.Now())
	logger.Printf("store.ReadLatestNetworkInfo(%d) => %v %v", safe.Chain, info, err)
	if err != nil {
		return err
	}
	if info == nil {
		return nil
	}
	latest, err := ethereum.RPCGetBlock(ctx, rpc, info.Hash)
	logger.Printf("ethereum.RPCGetBlock(%s %s) => %v %v", rpc, info.Hash, latest, err)
	if err != nil {
		return err
	}
	latestTxTime, err := ethereum.GetSafeLastTxTime(ctx, st.ChainID, rpc, safe.Address)
	logger.Printf("ethereum.GetSafeLastTxTime(%s %s) => %v %v", rpc, safe.Address, latestTxTime, err)
	if err != nil {
		return err
	}
	if latestTxTime.Add(safe.Timelock + 1*time.Hour).After(latest.Time) {
		return fmt.Errorf("safe %s is locked", safe.Address)
	}

	sbm, err := node.keeperStore.ReadPositiveEthereumTokenBalancesMap(ctx, safe.Address)
	logger.Printf("store.ReadPositiveEthereumTokenBalancesMap(%s) => %v %v", safe.Address, sbm, err)
	if err != nil {
		return err
	}
	oldOutputs, err := validateObserverEthereumSweep(safe, old, requestID, hash, "", sbm)
	if err != nil {
		return err
	}
	outputs, err := validateObserverEthereumSweep(safe, st, requestID, hash, oldOutputs[0].Destination, sbm)
	logger.Printf("validateObserverEthereumSweep(%s, %s) => %d %v", safe.Address, hash, len(outputs), err)
	if err != nil {
		return err
	}
	if !bytes.Equal(old.Message, st.Message) {
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}
	if !ethereum.CheckTransactionPartiallySignedBy(raw, safe.Observer) {
		return fmt.Errorf("ethereum.CheckTransactionPartiallySignedBy(%s, %s) observer", raw, safe.Observer)
	}
	signedRaw := st.Marshal()

	count, err := node.store.CountUnfinishedTransactionApprovalsForHolder(ctx, safe.Holder)
	logger.Printf("store.CountUnfinishedTransactionApprovalsForHolder(%s) => %d %v", safe.Holder, count, err)
	if err != nil {
		return err
	}
	if count != 1 {
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}

	switch {
	case !isHolderSigned: // Close account with safeBTC
		if keeperTransaction == nil {
			return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
		}
	case isHolderSigned: // Close account with holder key
		if !ethereum.CheckTransactionPartiallySignedBy(raw, safe.Holder) {
			return fmt.Errorf("ethereum.CheckTransactionPartiallySignedBy(%s, %s) holder", raw, safe.Holder)
		}
	}

	err = node.store.AddTransactionPartials(ctx, hash, hex.EncodeToString(signedRaw))
	logger.Printf("store.AddTransactionPartials(%s) => %v", hash, err)
	if err != nil {
		return err
	}
	return node.store.UpdateRecoveryState(ctx, safe.Address, hash, raw, common.RequestStatePending)
}

func (node *Node) httpCloseEthereumAccountRecoveryRequest(ctx context.Context, recovery *Recovery, id, txHash string, sigHex string) error {
	logger.Printf("node.httpCloseEthereumAccountRecoveryRequest(%s, %s)", txHash, sigHex)
	approval, err := node.store.ReadTransactionApproval(ctx, txHash)
	logger.Verbosef("store.ReadTransactionApproval(%s) => %v %v", txHash, approval, err)
	if err != nil || approval == nil {
		return err
	}
	if approval.State != common.RequestStateInitial {
		return nil
	}
	safe, err := node.keeperStore.ReadSafe(ctx, approval.Holder)
	if err != nil {
		return err
	}
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return err
	}

	msg := fmt.Appendf(nil, "REVOKE:%s:%s", id, approval.TransactionHash)
	err = ethereum.VerifyMessageSignature(safe.Observer, msg, sig, false)
	logger.Printf("observer: ethereum.VerifyMessageSignature(%v) => %v", approval, err)
	if err != nil {
		return err
	}

	// recover without holder key, need to revoke proposed tx
	if !ethereum.CheckTransactionPartiallySignedBy(approval.RawTransaction, approval.Holder) {
		tx, err := node.keeperStore.ReadTransaction(ctx, txHash)
		logger.Verbosef("keeperStore.ReadTransaction(%s) => %v %v", txHash, tx, err)
		if err != nil {
			return err
		}
		if id != tx.RequestId {
			return fmt.Errorf("invalid transaction id to close: %s %s", id, tx.RequestId)
		}

		oid := common.UniqueId(approval.TransactionHash, approval.TransactionHash)
		oid = common.UniqueId(oid, "REVOKERECOVERY")
		rid := uuid.Must(uuid.FromString(id))
		extra := append(rid.Bytes(), sig...)
		action := common.ActionEthereumSafeRevokeTransaction
		err = node.sendKeeperResponse(ctx, approval.Holder, byte(action), approval.Chain, oid, extra)
		logger.Printf("node.sendKeeperResponse(%s, %d, %s, %x)", approval.Holder, action, oid, extra)
		if err != nil {
			return err
		}
	}

	err = node.store.CloseRecoveryWithObserverKey(ctx, recovery.Address, txHash, sigHex+":"+approval.RawTransaction)
	logger.Printf("store.CloseRecoveryWithObserverKey(%s %s) => %v", recovery.Address, txHash, err)
	return err
}

func (node *Node) httpApproveEthereumTransaction(ctx context.Context, raw string) error {
	logger.Printf("node.httpApproveEthereumTransaction(%s)", raw)

	rb, _ := hex.DecodeString(raw)
	st, err := ethereum.UnmarshalSafeTransaction(rb)
	if err != nil {
		return err
	}

	approval, err := node.store.ReadTransactionApproval(ctx, st.RequestHash)
	logger.Verbosef("store.ReadTransactionApproval(%s) => %v %v", st.RequestHash, approval, err)
	if err != nil || approval == nil {
		return err
	}
	if approval.State != common.RequestStateInitial {
		return nil
	}
	if ethereum.CheckTransactionPartiallySignedBy(approval.RawTransaction, approval.Holder) {
		return nil
	}
	if !ethereum.CheckTransactionPartiallySignedBy(raw, approval.Holder) {
		return nil
	}
	tx, err := node.keeperStore.ReadTransaction(ctx, st.RequestHash)
	logger.Verbosef("keeperStore.ReadTransaction(%s) => %v %v", st.RequestHash, tx, err)
	if err != nil || tx == nil {
		return err
	}
	if h := st.GetRequestHash(tx.RequestId); h != tx.TransactionHash {
		return fmt.Errorf("invalid transaction hash: %s %s", h, tx.TransactionHash)
	}

	err = node.store.AddTransactionPartials(ctx, st.RequestHash, raw)
	logger.Printf("store.AddTransactionPartials(%s) => %v", st.RequestHash, err)
	return err
}

func (node *Node) httpRevokeEthereumTransaction(ctx context.Context, txHash string, sigHex string) error {
	logger.Printf("node.httpRevokeEthereumTransaction(%s, %s)", txHash, sigHex)
	approval, err := node.store.ReadTransactionApproval(ctx, txHash)
	logger.Verbosef("store.ReadTransactionApproval(%s) => %v %v", txHash, approval, err)
	if err != nil || approval == nil {
		return err
	}
	if approval.State != common.RequestStateInitial {
		return nil
	}
	if ethereum.CheckTransactionPartiallySignedBy(approval.RawTransaction, approval.Holder) {
		return nil
	}

	tx, err := node.keeperStore.ReadTransaction(ctx, txHash)
	logger.Verbosef("keeperStore.ReadTransaction(%s) => %v %v", txHash, tx, err)
	if err != nil {
		return err
	}
	if tx == nil || tx.State != common.RequestStateInitial {
		return fmt.Errorf("HTTP: %d", http.StatusNotAcceptable)
	}

	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return err
	}
	msg := fmt.Appendf(nil, "REVOKE:%s:%s", tx.RequestId, tx.TransactionHash)
	err = ethereum.VerifyMessageSignature(tx.Holder, msg, sig, false)
	logger.Printf("holder: ethereum.VerifyMessageSignature(%v) => %v", tx, err)
	if err != nil {
		safe, err := node.keeperStore.ReadSafe(ctx, tx.Holder)
		if err != nil {
			return err
		}
		err = ethereum.VerifyMessageSignature(safe.Observer, msg, sig, false)
		logger.Printf("observer: ethereum.VerifyMessageSignature(%v) => %v", tx, err)
		if err != nil {
			return err
		}
	}

	id := common.UniqueId(approval.TransactionHash, approval.TransactionHash)
	rid := uuid.Must(uuid.FromString(tx.RequestId))
	extra := append(rid.Bytes(), sig...)
	action := common.ActionEthereumSafeRevokeTransaction
	err = node.sendKeeperResponse(ctx, tx.Holder, byte(action), approval.Chain, id, extra)
	logger.Printf("node.sendKeeperResponse(%s, %d, %s, %x)", tx.Holder, action, id, extra)
	if err != nil {
		return err
	}

	err = node.store.RevokeTransactionApproval(ctx, txHash, sigHex+":"+approval.RawTransaction)
	logger.Printf("store.RevokeTransactionApproval(%s) => %v", txHash, err)
	return err
}

func (node *Node) httpCreateEthereumInheritanceTransaction(ctx context.Context, safe *store.Safe, lock *store.InheritanceLock, hash, raw string) (*Transaction, error) {
	logger.Printf("node.httpCreateEthereumInheritanceTransaction(%s)", raw)
	if ethereum.CheckTransactionPartiallySignedBy(raw, safe.Holder) {
		return nil, fmt.Errorf("invalid inheritance tx signer: holder")
	}
	rb, err := hex.DecodeString(raw)
	if err != nil {
		return nil, err
	}
	st, err := ethereum.UnmarshalSafeTransaction(rb)
	logger.Printf("ethereum.UnmarshalSafeTransaction(%v) => %v %v", raw, st, err)
	if err != nil {
		return nil, err
	}
	if st.RequestHash != hash {
		return nil, fmt.Errorf("invalid inheritance tx hash: %s %s", st.RequestHash, hash)
	}

	approval, err := node.store.ReadTransactionApproval(ctx, hash)
	logger.Verbosef("store.ReadTransactionApproval(%s) => %v %v", hash, approval, err)
	if err != nil {
		return nil, err
	}
	if approval != nil {
		return nil, fmt.Errorf("inheritance transaction already exists: %s", hash)
	}

	rpc, _, _ := node.ethereumParams(safe.Chain)
	info, err := node.keeperStore.ReadLatestNetworkInfo(ctx, safe.Chain, time.Now())
	logger.Printf("store.ReadLatestNetworkInfo(%d) => %v %v", safe.Chain, info, err)
	if err != nil || info == nil {
		return nil, fmt.Errorf("store.ReadLatestNetworkInfo(%d) => %v %v", safe.Chain, info, err)
	}
	latest, err := ethereum.RPCGetBlock(ctx, rpc, info.Hash)
	logger.Printf("ethereum.RPCGetBlock(%s %s) => %v %v", rpc, info.Hash, latest, err)
	if err != nil {
		return nil, err
	}
	latestTxTime, err := ethereum.GetSafeLastTxTime(ctx, st.ChainID, rpc, safe.Address)
	logger.Printf("ethereum.GetSafeLastTxTime(%s %s) => %v %v", rpc, safe.Address, latestTxTime, err)
	if err != nil {
		return nil, err
	}
	if latestTxTime.Add(lock.Duration + 1*time.Hour).After(latest.Time) {
		return nil, fmt.Errorf("safe %s is locked", safe.Address)
	}

	sbm, err := node.keeperStore.ReadPositiveEthereumTokenBalancesMap(ctx, safe.Address)
	logger.Printf("store.ReadPositiveEthereumTokenBalancesMap(%s) => %v %v", safe.Address, sbm, err)
	if err != nil {
		return nil, err
	}
	outputs, err := validateObserverEthereumSweep(safe, st, lock.LockId, hash, "", sbm)
	logger.Printf("validateObserverEthereumSweep(%s, %s) => %d %v", safe.Address, hash, len(outputs), err)
	if err != nil {
		return nil, err
	}
	if !ethereum.CheckTransactionPartiallySignedBy(raw, safe.Observer) {
		return nil, fmt.Errorf("non-existed inheritance tx signer: observer")
	}

	approval = &Transaction{
		TransactionHash: hash,
		RawTransaction:  raw,
		Chain:           safe.Chain,
		Holder:          safe.Holder,
		Signer:          safe.Signer,
		State:           common.RequestStateInitial,
		CreatedAt:       time.Now().UTC(),
		UpdatedAt:       time.Now().UTC(),
	}
	r := &Recovery{
		Address:         safe.Address,
		Chain:           safe.Chain,
		Holder:          safe.Holder,
		Observer:        safe.Observer,
		RawTransaction:  raw,
		TransactionHash: hash,
		State:           common.RequestStateInitial,
		IsInheritance:   true,
		CreatedAt:       time.Now().UTC(),
		UpdatedAt:       time.Now().UTC(),
	}
	return approval, node.store.WriteInitialRecoveryWithApproval(ctx, r, approval)
}
