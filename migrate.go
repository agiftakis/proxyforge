package main

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// schemaVersion is the traffic database version this build writes. It is stored in
// the database's PRAGMA user_version; a database made from the schema constant alone
// is version 0.
const schemaVersion = 3

// migrateFailAfterFirstStep, if set, is called after the first ALTER of the version-0
// step, and an error it returns aborts the migration. Tests only; nil in production.
var migrateFailAfterFirstStep func() error

// migrate brings the traffic database up to schemaVersion. Every step runs in one
// transaction, so a database is either fully migrated or left exactly as it was.
//
// It uses one dedicated connection, because a transaction started with a plain
// BEGIN statement belongs to the connection that ran it.
func migrate(db *sql.DB) (err error) {
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()

	// IMMEDIATE takes the write lock now, so no other writer can slip in between
	// reading the version and changing the table.
	if _, err := conn.ExecContext(ctx, "BEGIN IMMEDIATE"); err != nil {
		return fmt.Errorf("migrate traffic database: %w", err)
	}
	committed := false
	defer func() {
		if !committed {
			if _, rbErr := conn.ExecContext(ctx, "ROLLBACK"); rbErr != nil {
				err = errors.Join(err, fmt.Errorf("roll back traffic database migration: %w", rbErr))
			}
		}
	}()

	var version int
	if err := conn.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version); err != nil {
		return fmt.Errorf("migrate traffic database: read version: %w", err)
	}

	switch version {
	case schemaVersion:
		// Already current: nothing to change. The deferred ROLLBACK ends the
		// read-only transaction.
		return nil
	case 0, 1, 2:
		// Steps below run in order, each guarded by the version it upgrades from.
	default:
		return fmt.Errorf("the traffic database was made by a different version of ProxyForge (database version %d; this version understands up to %d), so it was left unchanged", version, schemaVersion)
	}

	if version == 0 {
		// Version 0 to 1: History flags for exchanges edited in Intercept.
		if _, err := conn.ExecContext(ctx, `ALTER TABLE traffic ADD COLUMN request_edited INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("migrate traffic database to version 1: %w", err)
		}
		if migrateFailAfterFirstStep != nil {
			if err := migrateFailAfterFirstStep(); err != nil {
				return fmt.Errorf("migrate traffic database to version 1: %w", err)
			}
		}
		if _, err := conn.ExecContext(ctx, `ALTER TABLE traffic ADD COLUMN response_edited INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("migrate traffic database to version 1: %w", err)
		}
	}

	if version < 2 {
		// Version 1 to 2: the passive scanner's findings table, and a flag on
		// each exchange recording whether the scanner has seen it, so a
		// history backfill never counts an exchange twice.
		if _, err := conn.ExecContext(ctx, `ALTER TABLE traffic ADD COLUMN scanned INTEGER NOT NULL DEFAULT 0`); err != nil {
			return fmt.Errorf("migrate traffic database to version 2: %w", err)
		}
		if _, err := conn.ExecContext(ctx, findingsSchema); err != nil {
			return fmt.Errorf("migrate traffic database to version 2: %w", err)
		}
	}

	if version < 3 {
		// Version 2 to 3: findings gain an origin — passive (the Phase 5
		// rules over captured traffic) or active (the Phase 6 Nuclei
		// scanner) — and the dedupe key grows to include it: the same rule
		// firing passively and actively on one host is two findings, not
		// one. SQLite cannot change a table's UNIQUE constraint in place,
		// so the table is rebuilt around the copied rows.
		if _, err := conn.ExecContext(ctx, findingsV3Schema); err != nil {
			return fmt.Errorf("migrate traffic database to version 3: %w", err)
		}
		if _, err := conn.ExecContext(ctx, `INSERT INTO findings_v3 (
			id, host, rule_id, subject, severity, title, explanation, detail,
			count, first_seen, last_seen, example_id, partial, origin
		) SELECT
			id, host, rule_id, subject, severity, title, explanation, detail,
			count, first_seen, last_seen, example_id, partial, 'passive'
		FROM findings`); err != nil {
			return fmt.Errorf("migrate traffic database to version 3: %w", err)
		}
		if _, err := conn.ExecContext(ctx, `DROP TABLE findings`); err != nil {
			return fmt.Errorf("migrate traffic database to version 3: %w", err)
		}
		if _, err := conn.ExecContext(ctx, `ALTER TABLE findings_v3 RENAME TO findings`); err != nil {
			return fmt.Errorf("migrate traffic database to version 3: %w", err)
		}
	}

	// PRAGMA statements take no parameters; schemaVersion is a constant.
	if _, err := conn.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", schemaVersion)); err != nil {
		return fmt.Errorf("migrate traffic database: set version: %w", err)
	}
	if _, err := conn.ExecContext(ctx, "COMMIT"); err != nil {
		return fmt.Errorf("migrate traffic database: commit: %w", err)
	}
	committed = true
	return nil
}
