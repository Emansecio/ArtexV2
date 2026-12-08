package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type rowScanner interface {
	Scan(dest ...any) error
}

type queryer interface {
	Query(string, ...any) (*sql.Rows, error)
}

type ctxQueryer interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}

type rowQueryer interface {
	QueryRow(string, ...any) *sql.Row
}

type ctxRowQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

type execer interface {
	Exec(string, ...any) (sql.Result, error)
}

// querySlice executes query on q and scans every row via scan into a slice.
func querySlice[T any](q queryer, scan func(rowScanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// querySliceCtx executes query on q with ctx and scans every row via scan.
func querySliceCtx[T any](ctx context.Context, q ctxQueryer, scan func(rowScanner) (T, error), query string, args ...any) ([]T, error) {
	rows, err := q.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []T
	for rows.Next() {
		item, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// queryOne scans a single row using scan, returning (nil, nil) on sql.ErrNoRows.
func queryOne[T any](q rowQueryer, scan func(rowScanner) (T, error), query string, args ...any) (*T, error) {
	item, err := scan(q.QueryRow(query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

// queryOneCtx scans a single row with ctx, returning (nil, nil) on sql.ErrNoRows.
func queryOneCtx[T any](ctx context.Context, q ctxRowQueryer, scan func(rowScanner) (T, error), query string, args ...any) (*T, error) {
	item, err := scan(q.QueryRowContext(ctx, query, args...))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &item, nil
}

// queryScalar scans a single scalar value from QueryRow.
func queryScalar[T any](q rowQueryer, query string, args ...any) (T, error) {
	var v T
	err := q.QueryRow(query, args...).Scan(&v)
	return v, err
}

// queryScalars scans a single-column result set into []T.
func queryScalars[T any](q queryer, query string, args ...any) ([]T, error) {
	return querySlice(q, func(r rowScanner) (T, error) {
		var v T
		return v, r.Scan(&v)
	}, query, args...)
}

// queryMap scans a 2-column result set into map[K]V.
func queryMap[K comparable, V any](q queryer, query string, args ...any) (map[K]V, error) {
	return queryMapBy(q, func(r rowScanner) (K, V, error) {
		var k K
		var v V
		return k, v, r.Scan(&k, &v)
	}, query, args...)
}

// queryMapBy scans rows into map[K]V using scan.
func queryMapBy[K comparable, V any](q queryer, scan func(rowScanner) (K, V, error), query string, args ...any) (map[K]V, error) {
	rows, err := q.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[K]V{}
	for rows.Next() {
		k, v, err := scan(rows)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, rows.Err()
}

// withTx runs fn inside a transaction and commits if fn returns nil.
func withTx(d *DB, fn func(*sql.Tx) error) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// withTxCtx runs fn inside a context transaction and commits if fn returns nil.
func withTxCtx(ctx context.Context, d *DB, fn func(*sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

// execAffected runs Exec and returns rows affected.
func execAffected(q execer, query string, args ...any) (int64, error) {
	res, err := q.Exec(query, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// execIgnore runs Exec and returns only the error.
func execIgnore(q execer, query string, args ...any) error {
	_, err := q.Exec(query, args...)
	return err
}

func nullStr(s string) sql.NullString { return sql.NullString{String: s, Valid: s != ""} }
func nullInt64(v int64) sql.NullInt64 { return sql.NullInt64{Int64: v, Valid: v != 0} }
func nullPtrInt(n sql.NullInt64) *int {
	if !n.Valid {
		return nil
	}
	v := int(n.Int64)
	return &v
}
func nullPtrInt64(n sql.NullInt64) *int64 {
	if !n.Valid {
		return nil
	}
	v := n.Int64
	return &v
}
func nullPtrTime(t sql.NullTime) *time.Time {
	if !t.Valid {
		return nil
	}
	v := t.Time
	return &v
}
func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}
