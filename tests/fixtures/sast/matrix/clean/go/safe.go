package matrixclean

import (
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"net/http"
	"os/exec"
)

func secureTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
}

func listDirectorySafe(userDir string) ([]byte, error) {
	return exec.Command("ls", "-la", userDir).CombinedOutput()
}

func checkUptimeStatic() ([]byte, error) {
	return exec.Command("sh", "-c", "uptime").CombinedOutput()
}

func findUserParameterized(db *sql.DB, userID string) (*sql.Rows, error) {
	return db.Query("SELECT id, email FROM users WHERE id = $1", userID)
}

func findEmailParameterized(db *sql.DB, userID string) *sql.Row {
	return db.QueryRow("SELECT email FROM users WHERE id = $1", userID)
}

func fetchHealthStatic() (*http.Response, error) {
	return http.Get("https://api.example.com/health")
}

func buildStatusRequestStatic() (*http.Request, error) {
	return http.NewRequest(http.MethodGet, "https://api.example.com/status", nil)
}

func strongSha256Hash(data []byte) []byte {
	h := sha256.New()
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func strongSha256Sum(data []byte) [32]byte {
	return sha256.Sum256(data)
}
