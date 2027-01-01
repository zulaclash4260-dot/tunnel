package transport

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"zlmk-tunnel/internal/config"
	zcr "zlmk-tunnel/internal/crypto"
)

const (
	OpPing    byte = 0x00
	OpOpenTCP byte = 0x01
	OpOpenUDP byte = 0x02
)

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func featureByte(cfg *config.Config) byte {
	f := zcr.FeatTCP | zcr.FeatUDP
	if cfg.Pad {
		f |= zcr.FeatPad
	}
	if cfg.Transport == "aead" {
		f |= zcr.FeatAEAD
	}
	return f
}

func writePad(w io.Writer) error {
	var lenB [1]byte
	_, _ = rand.Read(lenB[:])
	n := 16 + int(lenB[0]%64)
	buf := make([]byte, 1+n)
	buf[0] = byte(n)
	_, _ = rand.Read(buf[1:])
	_, err := w.Write(buf)
	return err
}

func readPad(r io.Reader) error {
	var lenB [1]byte
	if _, err := io.ReadFull(r, lenB[:]); err != nil {
		return err
	}
	if lenB[0] == 0 {
		return nil
	}
	discard := make([]byte, int(lenB[0]))
	_, err := io.ReadFull(r, discard)
	return err
}

// AcceptCarrier performs the listening-side transport handshake + zero-wire-secret HMAC auth.
func AcceptCarrier(raw net.Conn, cfg *config.Config, tlsCfg *tls.Config) (net.Conn, error) {
	TuneTCP(raw)
	_ = raw.SetDeadline(time.Now().Add(8 * time.Second))

	var c net.Conn = raw
	if cfg.Transport == "wssnomux" || cfg.Transport == "tlsnomux" {
		tc := tls.Server(raw, tlsCfg)
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			return nil, err
		}
		c = tc
	}

	br := bufio.NewReaderSize(c, 4096)
	chal, err := zcr.RandomChallenge(32)
	if err != nil {
		_ = c.Close()
		return nil, err
	}

	if cfg.Transport == "wssnomux" {
		reqLine, err := br.ReadString('\n')
		if err != nil || !strings.Contains(reqLine, "GET "+cfg.WSPath+" ") {
			_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 2\r\n\r\nOK"))
			_ = c.Close()
			return nil, errors.New("http probe rejected")
		}
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				_ = c.Close()
				return nil, err
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		respHTTP := fmt.Sprintf("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n", hex.EncodeToString(chal))
		if _, err := c.Write([]byte(respHTTP)); err != nil {
			_ = c.Close()
			return nil, err
		}
	} else {
		if _, err := c.Write(chal); err != nil {
			_ = c.Close()
			return nil, err
		}
	}

	if cfg.Pad {
		if err := readPad(br); err != nil {
			_ = c.Close()
			return nil, err
		}
		if err := writePad(c); err != nil {
			_ = c.Close()
			return nil, err
		}
	}

	auth := make([]byte, 33)
	if _, err := io.ReadFull(br, auth); err != nil {
		_ = c.Close()
		return nil, err
	}
	wantFeat := featureByte(cfg)
	if auth[0] != wantFeat || !zcr.VerifyAuthMAC(cfg.Token, chal, auth[0], auth[1:]) {
		_ = c.Close()
		return nil, errors.New("auth failed or feature mismatch")
	}

	_ = c.SetDeadline(time.Time{})
	bc := &bufConn{Conn: c, r: br}

	if cfg.Transport == "aead" {
		c2s, s2c, err := zcr.DeriveDirectionalKeys(cfg.Token, chal)
		if err != nil {
			_ = bc.Close()
			return nil, err
		}
		// Listener writes with s2c, reads with c2s
		ac, err := zcr.NewAEADConn(bc, s2c, c2s)
		if err != nil {
			_ = bc.Close()
			return nil, err
		}
		return ac, nil
	}
	return bc, nil
}

// DialCarrier performs the dialing-side transport handshake + optional TLS ClientHello fragmentation + HMAC auth.
func DialCarrier(cfg *config.Config) (net.Conn, error) {
	raw, err := net.DialTimeout("tcp", cfg.RemoteAddr, 6*time.Second)
	if err != nil {
		return nil, err
	}
	TuneTCP(raw)
	_ = raw.SetDeadline(time.Now().Add(8 * time.Second))

	var base net.Conn = raw
	if cfg.TLSFragment && (cfg.Transport == "wssnomux" || cfg.Transport == "tlsnomux") {
		base = zcr.NewFragConn(raw, cfg.FragMin, cfg.FragMax)
	}

	var c net.Conn = base
	if cfg.Transport == "wssnomux" || cfg.Transport == "tlsnomux" {
		tlsCfg := &tls.Config{
			ServerName:         cfg.SNI,
			InsecureSkipVerify: cfg.ServerPin != "", // When pinned, verify the exact certificate below.
			MinVersion:         tls.VersionTLS13,
		}
		if cfg.ServerPin != "" {
			tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 || fmt.Sprintf("%x", sha256.Sum256(cs.PeerCertificates[0].Raw)) != cfg.ServerPin {
					return errors.New("untrusted tunnel certificate")
				}
				return nil
			}
		}
		tc := tls.Client(base, tlsCfg)
		if err := tc.Handshake(); err != nil {
			_ = raw.Close()
			return nil, err
		}
		c = tc
	}

	br := bufio.NewReaderSize(c, 4096)
	var chal []byte

	if cfg.Transport == "wssnomux" {
		req := fmt.Sprintf("GET %s HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nUser-Agent: %s\r\n\r\n",
			cfg.WSPath, cfg.SNI, cfg.UserAgent)
		if _, err := c.Write([]byte(req)); err != nil {
			_ = c.Close()
			return nil, err
		}
		status, err := br.ReadString('\n')
		if err != nil || !strings.Contains(status, "101") {
			_ = c.Close()
			return nil, errors.New("websocket upgrade rejected")
		}
		var chalHex string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				_ = c.Close()
				return nil, err
			}
			if strings.HasPrefix(strings.ToLower(line), "sec-websocket-accept:") {
				chalHex = strings.TrimSpace(strings.SplitN(line, ":", 2)[1])
			}
			if line == "\r\n" || line == "\n" {
				break
			}
		}
		chal, err = hex.DecodeString(chalHex)
		if err != nil || len(chal) != 32 {
			_ = c.Close()
			return nil, errors.New("invalid websocket challenge")
		}
	} else {
		chal = make([]byte, 32)
		if _, err := io.ReadFull(br, chal); err != nil {
			_ = c.Close()
			return nil, err
		}
	}

	if cfg.Pad {
		if err := writePad(c); err != nil {
			_ = c.Close()
			return nil, err
		}
		if err := readPad(br); err != nil {
			_ = c.Close()
			return nil, err
		}
	}

	feat := featureByte(cfg)
	mac := zcr.ComputeAuthMAC(cfg.Token, chal, feat)
	auth := make([]byte, 33)
	auth[0] = feat
	copy(auth[1:], mac)
	if _, err := c.Write(auth); err != nil {
		_ = c.Close()
		return nil, err
	}

	_ = c.SetDeadline(time.Time{})
	bc := &bufConn{Conn: c, r: br}

	if cfg.Transport == "aead" {
		c2s, s2c, err := zcr.DeriveDirectionalKeys(cfg.Token, chal)
		if err != nil {
			_ = bc.Close()
			return nil, err
		}
		// Dialer writes with c2s, reads with s2c
		ac, err := zcr.NewAEADConn(bc, c2s, s2c)
		if err != nil {
			_ = bc.Close()
			return nil, err
		}
		return ac, nil
	}
	return bc, nil
}
