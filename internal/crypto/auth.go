package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
)

const (
	ProtoVersion byte = 0x02

	FeatTCP      byte = 1 << 0
	FeatUDP      byte = 1 << 1
	FeatPad      byte = 1 << 2
	FeatAEAD     byte = 1 << 3
)

// ComputeAuthMAC computes HMAC-SHA256(token, challenge || protoVersion || features).
// The token itself is NEVER transmitted on the wire, and feature flags are authenticated
// so an active MITM cannot silently strip capabilities.
func ComputeAuthMAC(token string, challenge []byte, features byte) []byte {
	h := hmac.New(sha256.New, []byte(token))
	h.Write(challenge)
	h.Write([]byte{ProtoVersion, features})
	return h.Sum(nil)
}

func RandomChallenge(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

func VerifyAuthMAC(token string, challenge []byte, features byte, mac []byte) bool {
	if len(mac) != sha256.Size {
		return false
	}
	want := ComputeAuthMAC(token, challenge, features)
	return hmac.Equal(mac, want)
}

// DeriveDirectionalKeys derives two independent 32-byte AES-256 keys (c2s and s2c)
// from token + challenge so packets captured in one direction cannot be reflected back.
func DeriveDirectionalKeys(token string, challenge []byte) (c2s []byte, s2c []byte, err error) {
	if len(challenge) < 16 {
		return nil, nil, errors.New("challenge too short")
	}
	h1 := hmac.New(sha256.New, []byte(token))
	h1.Write([]byte("zlmk-c2s-v2:"))
	h1.Write(challenge)
	c2s = h1.Sum(nil)

	h2 := hmac.New(sha256.New, []byte(token))
	h2.Write([]byte("zlmk-s2c-v2:"))
	h2.Write(challenge)
	s2c = h2.Sum(nil)
	return c2s, s2c, nil
}
