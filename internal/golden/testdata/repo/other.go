package fixture

import (
	"crypto/aes"
	"crypto/ed25519"
	"crypto/md5"
	"crypto/sha1"
)

func block(key []byte) {
	_, _ = aes.NewCipher(key)
}

func signEd(priv ed25519.PrivateKey, msg []byte) []byte {
	return ed25519.Sign(priv, msg)
}

func digests(b []byte) {
	_ = md5.Sum(b)
	_ = sha1.Sum(b)
}
