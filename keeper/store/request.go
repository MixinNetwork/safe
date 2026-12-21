package store

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/MixinNetwork/mixin/crypto"
	"github.com/MixinNetwork/safe/common"
	"github.com/MixinNetwork/safe/mtg"
)

const evmAtomicActivationSequenceKey = "evm-atomic-activation-sequence"

var requestCols = []string{"request_id", "mixin_hash", "mixin_index", "asset_id", "amount", "role", "action", "curve", "holder", "extra", "state", "created_at", "updated_at", "sequence"}

func requestFromRow(row *sql.Row) (*common.Request, error) {
	var mh string
	var r common.Request
	err := row.Scan(&r.Id, &mh, &r.MixinIndex, &r.AssetId, &r.Amount, &r.Role, &r.Action, &r.Curve, &r.Holder, &r.ExtraHEX, &r.State, &r.CreatedAt, &time.Time{}, &r.Sequence)
	if err == sql.ErrNoRows {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	r.MixinHash, err = crypto.HashFromString(mh)
	return &r, err
}

func (s *SQLite3Store) WriteRequestIfNotExist(ctx context.Context, req *common.Request) error {
	if req.State == 0 || req.Role == 0 {
		panic(req)
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer common.Rollback(tx)

	existed, err := s.checkExistence(ctx, tx, "SELECT request_id FROM requests WHERE request_id=?", req.Id)
	if err != nil || existed {
		return err
	}

	vals := []any{req.Id, req.MixinHash.String(), req.MixinIndex, req.AssetId, req.Amount, req.Role, req.Action, req.Curve, req.Holder, req.ExtraHEX, req.State, req.CreatedAt, req.CreatedAt, req.Sequence}
	err = s.execOne(ctx, tx, buildInsertionSQL("requests", requestCols), vals...)
	if err != nil {
		return fmt.Errorf("INSERT requests %v", err)
	}
	return tx.Commit()
}

func (s *SQLite3Store) readRequest(ctx context.Context, tx *sql.Tx, id string) (*common.Request, error) {
	query := fmt.Sprintf("SELECT %s FROM requests WHERE request_id=?", strings.Join(requestCols, ","))
	row := tx.QueryRowContext(ctx, query, id)
	return requestFromRow(row)
}

func (s *SQLite3Store) ReadRequest(ctx context.Context, id string) (*common.Request, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer common.Rollback(tx)

	return s.readRequest(ctx, tx, id)
}

func (s *SQLite3Store) ReadEVMAtomicActivationSequence(ctx context.Context) (uint64, error) {
	v, err := s.ReadProperty(ctx, evmAtomicActivationSequenceKey)
	if err != nil || v == "" {
		return 0, err
	}
	seq, err := strconv.ParseUint(v, 10, 64)
	if err != nil || seq == 0 {
		return 0, fmt.Errorf("invalid EVM atomic activation sequence %q: %v", v, err)
	}
	return seq, nil
}

func (s *SQLite3Store) WriteEVMAtomicActivationWithRequest(ctx context.Context, req *common.Request) error {
	if req.Sequence == 0 {
		panic(req)
	}
	s.mutex.Lock()
	defer s.mutex.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer common.Rollback(tx)

	existed, err := s.checkExistence(ctx, tx, "SELECT value FROM properties WHERE key=?", evmAtomicActivationSequenceKey)
	if err != nil {
		return err
	}
	state := common.RequestStateDone
	if existed {
		state = common.RequestStateFailed
	} else {
		cols := []string{"key", "value", "created_at"}
		err = s.execOne(ctx, tx, buildInsertionSQL("properties", cols), evmAtomicActivationSequenceKey, strconv.FormatUint(req.Sequence, 10), time.Now().UTC())
		if err != nil {
			return fmt.Errorf("INSERT properties %v", err)
		}
	}

	err = s.execOne(ctx, tx, "UPDATE requests SET state=?, updated_at=? WHERE request_id=? AND state=?",
		state, time.Now().UTC(), req.Id, common.RequestStateInitial)
	if err != nil {
		return fmt.Errorf("UPDATE requests %v", err)
	}

	err = s.writeActionResult(ctx, tx, req.Output.OutputId, "", nil, req.Id)
	if err != nil {
		return err
	}

	return tx.Commit()
}

func (s *SQLite3Store) FailRequest(ctx context.Context, req *common.Request, compaction string, txs []*mtg.Transaction) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer common.Rollback(tx)

	err = s.execOne(ctx, tx, "UPDATE requests SET state=?, updated_at=? WHERE request_id=? AND state=?",
		common.RequestStateFailed, time.Now().UTC(), req.Id, common.RequestStateInitial)
	if err != nil {
		return fmt.Errorf("UPDATE requests %v", err)
	}

	err = s.writeActionResult(ctx, tx, req.Output.OutputId, compaction, txs, req.Id)
	if err != nil {
		return err
	}

	return tx.Commit()
}

func (s *SQLite3Store) ResetRequest(ctx context.Context, req *common.Request) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer common.Rollback(tx)

	_, err = tx.ExecContext(ctx, "UPDATE requests SET state=?, sequence=?, updated_at=? WHERE request_id=? AND state=?",
		common.RequestStateInitial, req.Sequence, time.Now().UTC(), req.Id, common.RequestStateFailed)
	if err != nil {
		return fmt.Errorf("UPDATE requests %v", err)
	}

	return tx.Commit()
}

func (s *SQLite3Store) ReadPendingRequest(ctx context.Context) (*common.Request, error) {
	query := fmt.Sprintf("SELECT %s FROM requests WHERE state=? ORDER BY created_at ASC, request_id ASC LIMIT 1", strings.Join(requestCols, ","))
	row := s.db.QueryRowContext(ctx, query, common.RequestStateInitial)

	return requestFromRow(row)
}

func (s *SQLite3Store) ReadLatestRequest(ctx context.Context) (*common.Request, error) {
	query := fmt.Sprintf("SELECT %s FROM requests ORDER BY created_at DESC, request_id DESC LIMIT 1", strings.Join(requestCols, ","))
	row := s.db.QueryRowContext(ctx, query)

	return requestFromRow(row)
}
