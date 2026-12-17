package tlsdemo

import "crypto/tls"

func unsafeConfig() *tls.Config {
	// ruleid: sast.go.insecure-tls
	return &tls.Config{InsecureSkipVerify: true}
}

func safeConfig() *tls.Config {
	// ok: sast.go.insecure-tls
	return &tls.Config{MinVersion: tls.VersionTLS12}
}
