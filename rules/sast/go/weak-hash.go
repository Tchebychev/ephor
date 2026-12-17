package hashdemo

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
)

func sumMd5Unsafe(data []byte) [16]byte {
	// ruleid: sast.go.weak-hash
	return md5.Sum(data)
}

func hashSha1Unsafe(data []byte) []byte {
	// ruleid: sast.go.weak-hash
	h := sha1.New()
	_, _ = h.Write(data)
	return h.Sum(nil)
}

func sumSha256Safe(data []byte) [32]byte {
	// ok: sast.go.weak-hash
	return sha256.Sum256(data)
}
