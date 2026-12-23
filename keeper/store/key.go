package store

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
	"time"

	"github.com/MixinNetwork/safe/common"
)

type Key struct {
	Public    string
	Curve     byte
	RequestId string
	Role      byte
	Extra     string
	Flags     byte
	Holder    sql.NullString
	CreatedAt time.Time
	UpdatedAt time.Time
}

var keyCols = []string{"public_key", "curve", "request_id", "role", "extra", "flags", "holder", "created_at", "updated_at"}

func keyValsFromRequest(r *common.Request, role int, extra []byte, flags byte) []any {
	return []any{r.Holder, r.Curve, r.Id, role, hex.EncodeToString(extra), flags, sql.NullString{}, r.CreatedAt, r.CreatedAt}
}

func (s *SQLite3Store) ReadKey(ctx context.Context, public string) (*Key, error) {
	query := fmt.Sprintf("SELECT %s FROM keys WHERE public_key=?", strings.Join(keyCols, ","))
	row := s.db.QueryRowContext(ctx, query, public)

	var k Key
	err := row.Scan(&k.Public, &k.Curve, &k.RequestId, &k.Role, &k.Extra, &k.Flags, &k.Holder, &k.CreatedAt, &k.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &k, err
}

func (s *SQLite3Store) CountSpareKeys(ctx context.Context, curve, flags byte, role int) (int, error) {
	query := "SELECT COUNT(*) FROM keys WHERE role=? AND curve=? AND flags=? AND holder IS NULL"
	row := s.db.QueryRowContext(ctx, query, role, curve, flags)

	var count int
	err := row.Scan(&count)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return count, err
}

func (s *SQLite3Store) WriteKeyFromRequest(ctx context.Context, req *common.Request, role int, extra []byte, flags byte) error {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer common.Rollback(tx)

	if common.NormalizeCurve(req.Curve) != req.Curve {
		panic(req.Curve)
	}

	err = s.execOne(ctx, tx, buildInsertionSQL("keys", keyCols), keyValsFromRequest(req, role, extra, flags)...)
	if err != nil {
		return fmt.Errorf("INSERT keys %v", err)
	}
	err = s.execOne(ctx, tx, "UPDATE requests SET state=?, updated_at=? WHERE request_id=?",
		common.RequestStateDone, time.Now().UTC(), req.Id)
	if err != nil {
		return fmt.Errorf("UPDATE requests %v", err)
	}

	err = s.writeActionResult(ctx, tx, req.Output.OutputId, "", nil, req.Id)
	if err != nil {
		return err
	}

	return tx.Commit()
}

func (s *SQLite3Store) AssignSignerAndObserverToHolder(ctx context.Context, req *common.Request, maturity time.Duration, observerPref string) (string, string, error) {
	s.mutex.Lock()
	defer s.mutex.Unlock()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", "", err
	}
	defer common.Rollback(tx)

	reqCrv := common.NormalizeCurve(req.Curve)
	signer, signerCrv, err := readKeyWithRoleAndHolder(ctx, tx, req.Holder, common.RequestRoleSigner)
	if err != nil {
		return "", "", err
	}
	observer, observerCrv, err := readKeyWithRoleAndHolder(ctx, tx, req.Holder, common.RequestRoleObserver)
	if err != nil {
		return "", "", err
	}
	if signer != "" && observer != "" {
		if signerCrv != reqCrv || observerCrv != reqCrv {
			panic(fmt.Errorf("AssignSignerAndObserverToHolder(%s) => %s %s", req.Holder, signer, observer))
		}
		return signer, observer, nil
	}
	if signer != "" || observer != "" {
		panic(req.Holder)
	}

	cutoff := req.CreatedAt.Add(-maturity)
	signer, err = readKeyWithRoleAndCurve(ctx, tx, common.RequestRoleSigner, reqCrv, cutoff, "")
	if err != nil {
		return "", "", err
	}
	observer, err = readKeyWithRoleAndCurve(ctx, tx, common.RequestRoleObserver, reqCrv, cutoff, observerPref)
	if err != nil {
		return "", "", err
	}
	if signer == "" || observer == "" {
		return "", "", err
	}

	err = s.execOne(ctx, tx, "UPDATE keys SET holder=?, updated_at=? WHERE public_key=? AND holder IS NULL AND role=? AND curve=?",
		req.Holder, req.CreatedAt, signer, common.RequestRoleSigner, reqCrv)
	if err != nil {
		return "", "", fmt.Errorf("UPDATE keys %v", err)
	}
	err = s.execOne(ctx, tx, "UPDATE keys SET holder=?, updated_at=? WHERE public_key=? AND holder IS NULL AND role=? AND curve=?",
		req.Holder, req.CreatedAt, observer, common.RequestRoleObserver, reqCrv)
	if err != nil {
		return "", "", fmt.Errorf("UPDATE keys %v", err)
	}

	return signer, observer, tx.Commit()
}

// CheckHolderUsed reports whether a registered key or an incompatible assignment
// prevents this holder from proposing an account.
func (s *SQLite3Store) CheckHolderUsed(ctx context.Context, pub string, crv byte, observerPref string) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer common.Rollback(tx)

	existed, err := s.checkExistence(ctx, tx, "SELECT curve FROM keys WHERE public_key=?", pub)
	if err != nil || existed {
		return existed, err
	}
	reqCrv := common.NormalizeCurve(crv)
	_, signerCrv, err := readKeyWithRoleAndHolder(ctx, tx, pub, common.RequestRoleSigner)
	if err != nil {
		return false, err
	}
	observer, observerCrv, err := readKeyWithRoleAndHolder(ctx, tx, pub, common.RequestRoleObserver)
	if err != nil {
		return false, err
	}
	if signerCrv == 0 && observerCrv == 0 {
		return false, nil
	}
	if signerCrv != observerCrv {
		panic(pub)
	}
	return signerCrv != reqCrv || (observerPref != "" && observerPref != observer), nil
}

func readKeyWithRoleAndHolder(ctx context.Context, tx *sql.Tx, holder string, role int) (string, byte, error) {
	var public string
	var curve byte
	row := tx.QueryRowContext(ctx, "SELECT public_key, curve FROM keys WHERE holder=? AND role=?", holder, role)
	err := row.Scan(&public, &curve)
	if err == sql.ErrNoRows {
		return "", 0, nil
	}
	return public, curve, err
}

func readKeyWithRoleAndCurve(ctx context.Context, tx *sql.Tx, role int, crv byte, cutoff time.Time, pref string) (string, error) {
	var public string
	query := "SELECT public_key FROM keys WHERE holder IS NULL AND role=? AND curve=? AND flags=? AND created_at<? ORDER BY created_at ASC, public_key ASC LIMIT 1"
	params := []any{role, crv, common.RequestFlagNone, cutoff}
	if pref != "" {
		query = "SELECT public_key FROM keys WHERE holder IS NULL AND role=? AND curve=? AND flags=? AND public_key=? LIMIT 1"
		params = []any{role, crv, common.RequestFlagCustomObserverKey, pref}
	}
	row := tx.QueryRowContext(ctx, query, params...)
	err := row.Scan(&public)
	if err == sql.ErrNoRows {
		return "", nil
	}
	return public, err
}
