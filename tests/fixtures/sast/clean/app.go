package clean

import (
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"net/http"
	"os/exec"
)

func secureTLS() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12}
}

func listDirSafe(userDir string) ([]byte, error) {
	return exec.Command("ls", "-la", userDir).CombinedOutput()
}

func findUserSafe(db *sql.DB, userID string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM users WHERE id = $1", userID)
}

func fetchHealthSafe() (*http.Response, error) {
	return http.Get("https://api.example.com/health")
}

func strongDigest(data []byte) [32]byte {
	return sha256.Sum256(data)
}
