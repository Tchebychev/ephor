package matrixvuln

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)

func insecureTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS12,
		InsecureSkipVerify: true,
	}
}

func runShellUnsafe(userDir string) ([]byte, error) {
	return exec.Command("sh", "-c", "ls -la "+userDir).CombinedOutput()
}

func runDynamicBinaryUnsafe(userBin string) ([]byte, error) {
	return exec.Command(userBin, "--version").CombinedOutput()
}

func findUserConcat(db *sql.DB, userID string) (*sql.Rows, error) {
	return db.Query("SELECT id, email FROM users WHERE id = " + userID)
}

func findUserSprintf(db *sql.DB, userName string) *sql.Row {
	return db.QueryRow(fmt.Sprintf("SELECT email FROM users WHERE name = '%s'", userName))
}

func fetchRemoteHTTP(userURL string) (*http.Response, error) {
	return http.Get(userURL)
}

func buildRemoteRequest(webhookURL string) (*http.Request, error) {
	return http.NewRequest(http.MethodPost, webhookURL, nil)
}

func legacyMd5Hash(data []byte) []byte {
	h := md5.New()
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func legacySha1Hash(data []byte) []byte {
	h := sha1.New()
	_, _ = h.Write(data)
	return h.Sum(nil)
}
