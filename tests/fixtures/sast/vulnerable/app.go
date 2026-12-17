package vulnerable

import (
	"crypto/md5"
	"crypto/tls"
	"database/sql"
	"fmt"
	"net/http"
	"os/exec"
)

func insecureTLS() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}

func runShell(userDir string) ([]byte, error) {
	return exec.Command("sh", "-c", "ls "+userDir).CombinedOutput()
}

func findUser(db *sql.DB, userID string) (*sql.Rows, error) {
	return db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %s", userID))
}

func fetchRemote(userURL string) (*http.Response, error) {
	return http.Get(userURL)
}

func weakDigest(data []byte) [16]byte {
	return md5.Sum(data)
}
