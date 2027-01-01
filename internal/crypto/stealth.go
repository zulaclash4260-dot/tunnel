package crypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"sync"
	"time"
)

// LoadOrGenerateCert loads a real PEM keypair if configured, or generates an ephemeral
// ECDSA P-256 certificate matching the configured SNI.
func LoadOrGenerateCert(certFile, keyFile, sni string) (tls.Certificate, error) {
	if certFile != "" && keyFile != "" {
		return tls.LoadX509KeyPair(certFile, keyFile)
	}
	if sni == "" {
		sni = "zlmk.invalid"
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: sni},
		DNSNames:     []string{sni},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(3650 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, nil
}

// FragConn splits ONLY the first TLS ClientHello record (0x16 0x03 ...) into small
// randomized TCP writes with millisecond jitter so stateless DPI cannot extract SNI.
type FragConn struct {
	net.Conn
	minChunk int
	maxChunk int
	done     bool
	mu       sync.Mutex
}

func NewFragConn(c net.Conn, minChunk, maxChunk int) *FragConn {
	if minChunk < 4 {
		minChunk = 10
	}
	if maxChunk <= minChunk {
		maxChunk = minChunk + 14
	}
	return &FragConn{Conn: c, minChunk: minChunk, maxChunk: maxChunk}
}

func randIntRange(minVal, maxVal int) int {
	if maxVal <= minVal {
		return minVal
	}
	var b [1]byte
	_, _ = rand.Read(b[:])
	return minVal + int(b[0])%(maxVal-minVal+1)
}

func (f *FragConn) Write(p []byte) (int, error) {
	f.mu.Lock()
	if f.done || len(p) < 6 || p[0] != 0x16 || p[1] != 0x03 {
		f.done = true
		f.mu.Unlock()
		return f.Conn.Write(p)
	}
	f.done = true
	f.mu.Unlock()

	written := 0
	for written < len(p) {
		sz := randIntRange(f.minChunk, f.maxChunk)
		if written+sz > len(p) {
			sz = len(p) - written
		}
		n, err := f.Conn.Write(p[written : written+sz])
		written += n
		if err != nil {
			return written, err
		}
		if written < len(p) {
			time.Sleep(time.Duration(randIntRange(1, 4)) * time.Millisecond)
		}
	}
	return written, nil
}
