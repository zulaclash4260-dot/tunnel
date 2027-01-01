package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
)

const maxAEADChunk = 32 * 1024

// AEADConn wraps a net.Conn with framed AES-256-GCM authenticated encryption using
// separate directional keys and monotonic 96-bit nonces (zero nonce reuse, zero reflection).
type AEADConn struct {
	net.Conn
	wAEAD  cipher.AEAD
	rAEAD  cipher.AEAD
	wNonce uint64
	rNonce uint64
	wMu    sync.Mutex
	rMu    sync.Mutex
	rBuf   []byte
	wFrame []byte
	rFrame []byte
}

func NewAEADConn(c net.Conn, writeKey, readKey []byte) (*AEADConn, error) {
	wb, err := aes.NewCipher(writeKey)
	if err != nil {
		return nil, err
	}
	wa, err := cipher.NewGCM(wb)
	if err != nil {
		return nil, err
	}
	rb, err := aes.NewCipher(readKey)
	if err != nil {
		return nil, err
	}
	ra, err := cipher.NewGCM(rb)
	if err != nil {
		return nil, err
	}
	return &AEADConn{
		Conn:   c,
		wAEAD:  wa,
		rAEAD:  ra,
		wFrame: make([]byte, 0, maxAEADChunk+wa.Overhead()+2),
		rFrame: make([]byte, maxAEADChunk+ra.Overhead()),
	}, nil
}

func (a *AEADConn) Write(p []byte) (int, error) {
	a.wMu.Lock()
	defer a.wMu.Unlock()
	total := 0
	var nonce [12]byte
	for len(p) > 0 {
		n := len(p)
		if n > maxAEADChunk {
			n = maxAEADChunk
		}
		a.wNonce++
		binary.BigEndian.PutUint64(nonce[4:], a.wNonce)
		ct := a.wAEAD.Seal(a.wFrame[:2], nonce[:], p[:n], nil)
		binary.BigEndian.PutUint16(ct[:2], uint16(len(ct)-2))
		if _, err := a.Conn.Write(ct); err != nil {
			return total, err
		}
		p = p[n:]
		total += n
	}
	return total, nil
}

func (a *AEADConn) Read(p []byte) (int, error) {
	a.rMu.Lock()
	defer a.rMu.Unlock()
	if len(a.rBuf) > 0 {
		n := copy(p, a.rBuf)
		a.rBuf = a.rBuf[n:]
		return n, nil
	}
	var lenBuf [2]byte
	if _, err := io.ReadFull(a.Conn, lenBuf[:]); err != nil {
		return 0, err
	}
	flen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if flen <= a.rAEAD.Overhead() || flen > len(a.rFrame) {
		return 0, errors.New("aead: invalid frame length")
	}
	if _, err := io.ReadFull(a.Conn, a.rFrame[:flen]); err != nil {
		return 0, err
	}
	var nonce [12]byte
	a.rNonce++
	binary.BigEndian.PutUint64(nonce[4:], a.rNonce)
	pt, err := a.rAEAD.Open(a.rFrame[:0], nonce[:], a.rFrame[:flen], nil)
	if err != nil {
		return 0, errors.New("aead: authentication failed")
	}
	n := copy(p, pt)
	if n < len(pt) {
		a.rBuf = append(a.rBuf[:0], pt[n:]...)
	}
	return n, nil
}
