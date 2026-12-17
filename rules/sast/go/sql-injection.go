package sqldemo

import (
	"database/sql"
	"fmt"
)

func queryUnsafeFormat(db *sql.DB, userID string) (*sql.Rows, error) {
	// ruleid: sast.go.sql-injection
	return db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", userID))
}

func queryUnsafeConcat(db *sql.DB, userID string) (*sql.Rows, error) {
	// ruleid: sast.go.sql-injection
	return db.Query("SELECT * FROM users WHERE id = " + userID)
}

func querySafe(db *sql.DB, userID string) (*sql.Rows, error) {
	// ok: sast.go.sql-injection
	return db.Query("SELECT * FROM users WHERE id = $1", userID)
}
