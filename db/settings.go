package db

import (
	"database/sql"
	"strconv"
)

type settingEntry struct {
	value string
	ok    bool
}

// GetSetting returns the stored value (decrypted if secret) and ok=false when unset.
func (d *DB) GetSetting(key string) (value string, ok bool, err error) {
	cacheKey := "set:" + key
	if v, hit, _ := d.cfgRef().get(cacheKey); hit {
		e := v.(settingEntry)
		return e.value, e.ok, nil
	}
	_, _, gen := d.cfgRef().get(cacheKey)
	err = d.QueryRow(`SELECT value FROM settings WHERE key=$1`, key).Scan(&value)
	if err == sql.ErrNoRows {
		d.cfgRef().putIfGen(cacheKey, settingEntry{}, gen)
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	if c, secret := secretSetting(key); secret {
		if value, err = openSecret(c, value); err != nil {
			return "", false, err
		}
	}
	d.cfgRef().putIfGen(cacheKey, settingEntry{value: value, ok: true}, gen)
	return value, true, nil
}

func sealSetting(key, value string) (string, error) {
	if c, secret := secretSetting(key); secret {
		return sealSecret(c, value)
	}
	return value, nil
}

// SetSetting upserts a setting value.
func (d *DB) SetSetting(key, value string) error {
	value, err := sealSetting(key, value)
	if err != nil {
		return err
	}
	if err := execIgnore(d, `
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, key, value); err != nil {
		return err
	}
	d.cfgRef().drop("set:" + key)
	return nil
}

// InsertSettingIfAbsent writes only when key does not exist yet.
func (d *DB) InsertSettingIfAbsent(key, value string) (bool, error) {
	var err error
	if value, err = sealSetting(key, value); err != nil {
		return false, err
	}
	n, err := execAffected(d, `INSERT INTO settings(key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`, key, value)
	if err != nil {
		return false, err
	}
	if n > 0 {
		d.cfgRef().drop("set:" + key)
	}
	return n > 0, nil
}

// RotatePassword stores hash and increments the monotonic version atomically.
func (d *DB) RotatePassword(hashKey, hash, versionKey string) (int64, error) {
	sealed, err := sealSetting(hashKey, hash)
	if err != nil {
		return 0, err
	}
	var version int64
	if err := withTx(d, func(tx *sql.Tx) error {
		if err := execIgnore(tx, `
INSERT INTO settings(key, value) VALUES ($1, $2)
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, hashKey, sealed); err != nil {
			return err
		}
		raw, err := queryScalar[string](tx, `
INSERT INTO settings(key, value) VALUES ($1, '1')
ON CONFLICT (key) DO UPDATE SET value = (settings.value::bigint + 1)::text, updated_at = now()
RETURNING value`, versionKey)
		if err != nil {
			return err
		}
		version, err = strconv.ParseInt(raw, 10, 64)
		return err
	}); err != nil {
		return 0, err
	}
	d.cfgRef().drop("set:"+hashKey, "set:"+versionKey)
	return version, nil
}

// InsertPassword writes hash only when absent and initializes version to 1 atomically.
func (d *DB) InsertPassword(hashKey, hash, versionKey string) (int64, bool, error) {
	sealed, err := sealSetting(hashKey, hash)
	if err != nil {
		return 0, false, err
	}
	inserted := false
	if err := withTx(d, func(tx *sql.Tx) error {
		n, err := execAffected(tx, `INSERT INTO settings(key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`, hashKey, sealed)
		if err != nil || n == 0 {
			return err
		}
		inserted = true
		return execIgnore(tx, `
INSERT INTO settings(key, value) VALUES ($1, '1')
ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`, versionKey)
	}); err != nil || !inserted {
		return 0, false, err
	}
	d.cfgRef().drop("set:"+hashKey, "set:"+versionKey)
	return 1, true, nil
}

// GetBool returns the boolean setting, or def when unset/unparseable.
func (d *DB) GetBool(key string, def bool) bool {
	v, ok, err := d.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	return v == "true" || v == "1"
}

// SetBool stores a boolean setting as "true"/"false".
func (d *DB) SetBool(key string, val bool) error {
	return d.SetSetting(key, strconv.FormatBool(val))
}
