package pkce

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

func randomBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func base64URL(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func Generate() (verifier, challenge string) {
	ver := base64URL(randomBytes(32))
	sum := sha256.Sum256([]byte(ver))
	chal := base64URL(sum[:])
	return ver, chal
}
