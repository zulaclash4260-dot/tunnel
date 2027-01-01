package transport

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"
	"zlmk-tunnel/internal/api"

	"zlmk-tunnel/internal/config"
	zcr "zlmk-tunnel/internal/crypto"
	"zlmk-tunnel/internal/health"
)

const opProbe byte = 3

type pooledCarrier struct {
	conn   net.Conn
	bornAt time.Time
}

// Run starts either the Iran relay or the Foreign delivery node in reverse or direct direction.
func Run(ctx context.Context, cfg *config.Config, stats *health.Stats) error {
	if cfg.Mode == "iran" {
		return runIran(ctx, cfg, stats)
	}
	api.StartReadOnlyServer(cfg, stats, nil)
	return runForeign(ctx, cfg, stats)
}

// ==================== IRAN RELAY ====================
func runIran(ctx context.Context, cfg *config.Config, stats *health.Stats) error {
	ports, err := cfg.ParsePorts()
	if err != nil {
		return err
	}

	var getCarrier func(op byte, dstPort uint16) (net.Conn, error)

	if cfg.Direction == "reverse" {
		// Reverse mode: Iran listens on ListenAddr and receives pre-warmed connections from Foreign.
		var tlsCfg *tls.Config
		if cfg.Transport == "wssnomux" || cfg.Transport == "tlsnomux" {
			cert, err := zcr.LoadOrGenerateCert(cfg.CertFile, cfg.KeyFile, cfg.SNI)
			if err != nil {
				return err
			}
			tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
		}
		ln, err := net.Listen("tcp", cfg.ListenAddr)
		if err != nil {
			return err
		}
		log.Printf("zlmk-tunnel v%s [IRAN %s · %s] carrier listening on %s (pool_max=%d, ports=%d)",
			config.Version, cfg.Direction, cfg.Transport, cfg.ListenAddr, cfg.PoolMaxIdle, len(ports))

		pool := make(chan pooledCarrier, cfg.PoolMaxIdle)

		go func() {
			<-ctx.Done()
			_ = ln.Close()
		}()

		go func() {
			for {
				raw, err := ln.Accept()
				if err != nil {
					if ctx.Err() != nil {
						return
					}
					time.Sleep(30 * time.Millisecond)
					continue
				}
				go func(rc net.Conn) {
					c, err := AcceptCarrier(rc, cfg, tlsCfg)
					if err != nil {
						stats.AuthFailures.Add(1)
						return
					}
					select {
					case pool <- pooledCarrier{conn: c, bornAt: time.Now()}:
						stats.IdlePool.Store(int64(len(pool)))
					default:
						_ = c.Close()
					}
				}(raw)
			}
		}()

		// Keepalive & idle socket recycler
		go func() {
			tk := time.NewTicker(time.Duration(cfg.KeepaliveSec) * time.Second)
			defer tk.Stop()
			maxAge := time.Duration(cfg.IdleMaxAgeSec) * time.Second
			for {
				select {
				case <-ctx.Done():
					return
				case <-tk.C:
					n := len(pool)
					for i := 0; i < n; i++ {
						select {
						case pc := <-pool:
							if time.Since(pc.bornAt) > maxAge {
								_ = pc.conn.Close()
								continue
							}
							_ = pc.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
							_, err := pc.conn.Write([]byte{OpPing})
							_ = pc.conn.SetWriteDeadline(time.Time{})
							if err != nil {
								_ = pc.conn.Close()
								continue
							}
							select {
							case pool <- pc:
							default:
								_ = pc.conn.Close()
							}
						default:
						}
					}
					stats.IdlePool.Store(int64(len(pool)))
				}
			}
		}()

		getCarrier = func(op byte, dstPort uint16) (net.Conn, error) {
			deadline := time.Now().Add(4 * time.Second)
			var hdr [3]byte
			hdr[0] = op
			binary.BigEndian.PutUint16(hdr[1:3], dstPort)
			for time.Now().Before(deadline) {
				select {
				case pc := <-pool:
					stats.IdlePool.Store(int64(len(pool)))
					_ = pc.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
					_, err := pc.conn.Write(hdr[:])
					_ = pc.conn.SetWriteDeadline(time.Time{})
					if err != nil {
						_ = pc.conn.Close()
						continue
					}
					return pc.conn, nil
				case <-time.After(40 * time.Millisecond):
				}
			}
			return nil, errors.New("carrier pool empty")
		}
	} else {
		// Direct mode: Iran dials Foreign on RemoteAddr and maintains its own pre-warmed pool.
		log.Printf("zlmk-tunnel v%s [IRAN %s · %s] dialing %s (pool_min=%d, ports=%d)",
			config.Version, cfg.Direction, cfg.Transport, cfg.RemoteAddr, cfg.PoolMinIdle, len(ports))
		pool := make(chan pooledCarrier, cfg.PoolMaxIdle)
		refillCh := make(chan struct{}, cfg.PoolMinIdle*2)

		spawn := func() {
			stats.InFlightPool.Add(1)
			go func() {
				c, err := DialCarrier(cfg)
				stats.InFlightPool.Add(-1)
				if err != nil {
					time.Sleep(300 * time.Millisecond)
					select {
					case refillCh <- struct{}{}:
					default:
					}
					return
				}
				select {
				case pool <- pooledCarrier{conn: c, bornAt: time.Now()}:
					stats.IdlePool.Store(int64(len(pool)))
				default:
					_ = c.Close()
				}
			}()
		}

		go func() {
			for i := 0; i < cfg.PoolMinIdle; i++ {
				spawn()
				time.Sleep(15 * time.Millisecond)
			}
			tk := time.NewTicker(time.Second)
			defer tk.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-refillCh:
				case <-tk.C:
				}
				// Retire unused direct connections before the remote read deadline.
				for n := len(pool); n > 0; n-- {
					select {
					case pc := <-pool:
						if time.Since(pc.bornAt) >= 30*time.Second {
							_ = pc.conn.Close()
							continue
						}
						select {
						case pool <- pc:
						default:
							_ = pc.conn.Close()
						}
					default:
					}
				}
				stats.IdlePool.Store(int64(len(pool)))
				need := cfg.PoolMinIdle - int(int64(len(pool))+stats.InFlightPool.Load())
				if need > 8 {
					need = 8
				}
				for i := 0; i < need; i++ {
					spawn()
				}
			}
		}()

		getCarrier = func(op byte, dstPort uint16) (net.Conn, error) {
			var hdr [3]byte
			hdr[0] = op
			binary.BigEndian.PutUint16(hdr[1:3], dstPort)
			for i := 0; i < 4; i++ {
				var c net.Conn
				select {
				case pc := <-pool:
					stats.IdlePool.Store(int64(len(pool)))
					select {
					case refillCh <- struct{}{}:
					default:
					}
					if time.Since(pc.bornAt) >= 35*time.Second {
						_ = pc.conn.Close()
						continue
					}
					c = pc.conn
				default:
					var err error
					c, err = DialCarrier(cfg)
					if err != nil {
						return nil, err
					}
				}
				_ = c.SetWriteDeadline(time.Now().Add(2 * time.Second))
				_, err := c.Write(hdr[:])
				_ = c.SetWriteDeadline(time.Time{})
				if err != nil {
					_ = c.Close()
					continue
				}
				return c, nil
			}
			return nil, errors.New("direct dial failed")
		}
	}

	// Start all configured user-facing TCP and/or UDP relay ports
	var wg sync.WaitGroup
	for _, pf := range ports {
		if pf.Proto == "udp" || pf.Proto == "both" {
			if err := StartUDPRelayPort(cfg.RelayHost, pf.ListenPort, pf.TargetPort, cfg.UDPStaleDropMs, getCarrier, stats); err != nil {
				return err
			}
		}
		if pf.Proto == "tcp" || pf.Proto == "both" {
			ln, err := net.Listen("tcp", net.JoinHostPort(cfg.RelayHost, strconv.Itoa(int(pf.ListenPort))))
			if err != nil {
				return err
			}
			go func(l net.Listener) {
				<-ctx.Done()
				_ = l.Close()
			}(ln)

			wg.Add(1)
			go func(l net.Listener, dstPort uint16) {
				defer wg.Done()
				for {
					uc, err := l.Accept()
					if err != nil {
						if ctx.Err() != nil {
							return
						}
						time.Sleep(20 * time.Millisecond)
						continue
					}
					TuneTCP(uc)
					go func(userConn net.Conn) {
						defer userConn.Close()
						peer, err := getCarrier(OpOpenTCP, dstPort)
						if err != nil {
							return
						}
						stats.ActiveTCP.Add(1)
						stats.TotalTCP.Add(1)
						defer stats.ActiveTCP.Add(-1)
						Splice(userConn, peer, stats)
					}(uc)
				}
			}(ln, pf.TargetPort)
		}
	}
	api.StartReadOnlyServer(cfg, stats, func() error {
		c, err := getCarrier(opProbe, 0)
		if err != nil {
			return err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		var sent, got [32]byte
		if _, err = rand.Read(sent[:]); err != nil {
			return err
		}
		if _, err = c.Write(sent[:]); err != nil {
			return err
		}
		if _, err = io.ReadFull(c, got[:]); err != nil {
			return err
		}
		if sent != got {
			return errors.New("invalid echo")
		}
		return nil
	})
	<-ctx.Done()
	wg.Wait()
	return nil
}

// ==================== FOREIGN DELIVERY NODE ====================
func serveForeignCarrier(c net.Conn, cfg *config.Config, stats *health.Stats, onActive func()) {
	defer c.Close()
	var op [1]byte
	for {
		_ = c.SetReadDeadline(time.Now().Add(45 * time.Second))
		if _, err := io.ReadFull(c, op[:]); err != nil {
			return
		}
		if op[0] == OpPing {
			continue
		}
		if op[0] == opProbe {
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			var frame [34]byte // two reserved port bytes and the challenge
			if _, err := io.ReadFull(c, frame[:]); err == nil {
				_, _ = c.Write(frame[2:])
			}
			return
		}
		if op[0] == OpOpenTCP || op[0] == OpOpenUDP {
			var pbuf [2]byte
			if _, err := io.ReadFull(c, pbuf[:]); err != nil {
				return
			}
			dstPort := binary.BigEndian.Uint16(pbuf[:])
			if cfg.AllowedPorts != nil && !slices.Contains(cfg.AllowedPorts, dstPort) {
				return
			}
			_ = c.SetReadDeadline(time.Time{})
			if onActive != nil {
				onActive()
			}
			if op[0] == OpOpenUDP {
				ServeUDPSessionForeign(c, cfg.TargetHost, dstPort, cfg.UDPStaleDropMs, stats)
				return
			}
			dst, err := DialTarget(cfg.TargetHost, dstPort)
			if err != nil {
				return
			}
			stats.ActiveTCP.Add(1)
			stats.TotalTCP.Add(1)
			defer stats.ActiveTCP.Add(-1)
			Splice(dst, c, stats)
			return
		}
		return
	}
}

func runForeign(ctx context.Context, cfg *config.Config, stats *health.Stats) error {
	if cfg.Direction == "direct" {
		// Direct mode: Foreign listens on ListenAddr for connections dialed by Iran.
		var tlsCfg *tls.Config
		if cfg.Transport == "wssnomux" || cfg.Transport == "tlsnomux" {
			cert, err := zcr.LoadOrGenerateCert(cfg.CertFile, cfg.KeyFile, cfg.SNI)
			if err != nil {
				return err
			}
			tlsCfg = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13}
		}
		ln, err := net.Listen("tcp", cfg.ListenAddr)
		if err != nil {
			return err
		}
		log.Printf("zlmk-tunnel v%s [FOREIGN %s · %s] listening on %s -> %s",
			config.Version, cfg.Direction, cfg.Transport, cfg.ListenAddr, cfg.TargetHost)
		go func() {
			<-ctx.Done()
			_ = ln.Close()
		}()
		for {
			raw, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil {
					return nil
				}
				time.Sleep(30 * time.Millisecond)
				continue
			}
			go func(rc net.Conn) {
				c, err := AcceptCarrier(rc, cfg, tlsCfg)
				if err != nil {
					stats.AuthFailures.Add(1)
					return
				}
				serveForeignCarrier(c, cfg, stats, nil)
			}(raw)
		}
	}

	// Reverse mode (default): Foreign maintains a pre-warmed pool of connections to Iran.
	log.Printf("zlmk-tunnel v%s [FOREIGN %s · %s] dialing %s (SNI=%s, min_idle=%d, target=%s)",
		config.Version, cfg.Direction, cfg.Transport, cfg.RemoteAddr, cfg.SNI, cfg.PoolMinIdle, cfg.TargetHost)

	refillCh := make(chan struct{}, cfg.PoolMinIdle*2)

	spawnOne := func() {
		dialDone := false
		finishDial := func() {
			if !dialDone {
				dialDone = true
				stats.InFlightPool.Add(-1)
			}
		}
		defer func() {
			finishDial()
			select {
			case refillCh <- struct{}{}:
			default:
			}
		}()

		c, err := DialCarrier(cfg)
		if err != nil {
			time.Sleep(350 * time.Millisecond)
			return
		}
		stats.IdlePool.Add(1)
		finishDial()

		inIdle := true
		leaveIdle := func() {
			if inIdle {
				inIdle = false
				stats.IdlePool.Add(-1)
				select {
				case refillCh <- struct{}{}:
				default:
				}
			}
		}
		defer leaveIdle()
		serveForeignCarrier(c, cfg, stats, leaveIdle)
	}

	launch := func() {
		stats.InFlightPool.Add(1)
		go spawnOne()
	}

	for i := 0; i < cfg.PoolMinIdle; i++ {
		launch()
		time.Sleep(15 * time.Millisecond)
	}

	tk := time.NewTicker(time.Second)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-refillCh:
		case <-tk.C:
		}
		need := cfg.PoolMinIdle - int(stats.IdlePool.Load()+stats.InFlightPool.Load())
		if need > 8 {
			need = 8
		}
		for i := 0; i < need; i++ {
			launch()
		}
	}
}
