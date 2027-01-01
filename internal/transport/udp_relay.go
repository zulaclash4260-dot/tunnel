package transport

import (
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"time"

	"zlmk-tunnel/internal/health"
)

type udpItem struct {
	data []byte
	at   time.Time
}

// ServeUDPSessionIran bridges one client UDP address over a dedicated carrier socket
// with a bounded per-session queue and stale-packet drop (default 500ms) so bulk TCP
// downloads never cause interactive UDP gaming/voice packets to queue up.
type udpSession struct {
	clientAddr *net.UDPAddr
	sendCh     chan udpItem
	closeOnce  sync.Once
	done       chan struct{}
}

func (u *udpSession) close() {
	u.closeOnce.Do(func() { close(u.done) })
}

func StartUDPRelayPort(host string, listenPort, targetPort uint16, staleDropMs int, getCarrier func(op byte, dstPort uint16) (net.Conn, error), stats *health.Stats) error {
	addr := &net.UDPAddr{IP: net.ParseIP(host), Port: int(listenPort)}
	uc, err := net.ListenUDP("udp", addr)
	if err != nil {
		return err
	}
	MarkUDPDSCP(uc)

	staleLimit := time.Duration(staleDropMs) * time.Millisecond
	var mu sync.Mutex
	sessions := make(map[string]*udpSession)

	go func() {
		buf := make([]byte, 65535)
		for {
			n, raddr, err := uc.ReadFromUDP(buf)
			if err != nil {
				time.Sleep(10 * time.Millisecond)
				continue
			}
			pkt := make([]byte, n)
			copy(pkt, buf[:n])
			key := raddr.String()

			mu.Lock()
			sess, ok := sessions[key]
			if !ok {
				sess = &udpSession{
					clientAddr: raddr,
					sendCh:     make(chan udpItem, 128),
					done:       make(chan struct{}),
				}
				sessions[key] = sess
				mu.Unlock()

				go func(k string, s *udpSession) {
					defer func() {
						s.close()
						mu.Lock()
						delete(sessions, k)
						mu.Unlock()
					}()
					peer, err := getCarrier(OpOpenUDP, targetPort)
					if err != nil {
						return
					}
					defer peer.Close()
					stats.ActiveUDP.Add(1)
					stats.TotalUDP.Add(1)
					defer stats.ActiveUDP.Add(-1)

					// Pump queued UDP datagrams -> carrier (dropping packets older than staleLimit!)
					go func() {
						var hdr [2]byte
						for {
							select {
							case <-s.done:
								return
							case item := <-s.sendCh:
								if time.Since(item.at) > staleLimit {
									stats.UDPDroppedOld.Add(1)
									continue
								}
								binary.BigEndian.PutUint16(hdr[:], uint16(len(item.data)))
								_ = peer.SetWriteDeadline(time.Now().Add(3 * time.Second))
								if _, err := peer.Write(hdr[:]); err != nil {
									_ = peer.Close()
									return
								}
								if _, err := peer.Write(item.data); err != nil {
									_ = peer.Close()
									return
								}
								stats.BytesTX.Add(int64(len(item.data)))
							}
						}
					}()

					// Pump carrier -> client UDP socket
					var lenBuf [2]byte
					rbuf := make([]byte, 65535)
					for {
						_ = peer.SetReadDeadline(time.Now().Add(60 * time.Second))
						if _, err := io.ReadFull(peer, lenBuf[:]); err != nil {
							return
						}
						dlen := int(binary.BigEndian.Uint16(lenBuf[:]))
						if dlen == 0 || dlen > len(rbuf) {
							return
						}
						if _, err := io.ReadFull(peer, rbuf[:dlen]); err != nil {
							return
						}
						_, _ = uc.WriteToUDP(rbuf[:dlen], s.clientAddr)
						stats.BytesRX.Add(int64(dlen))
					}
				}(key, sess)
			} else {
				mu.Unlock()
			}

			select {
			case sess.sendCh <- udpItem{data: pkt, at: time.Now()}:
			default:
				stats.UDPDroppedOld.Add(1)
			}
		}
	}()
	return nil
}

// ServeUDPSessionForeign handles a framed UDP stream on the foreign side, marking
// the target UDP socket with DSCP EF and forwarding datagrams to targetHost:dstPort.
func ServeUDPSessionForeign(carrier net.Conn, targetHost string, dstPort uint16, staleDropMs int, stats *health.Stats) {
	defer carrier.Close()
	raddr, err := net.ResolveUDPAddr("udp", net.JoinHostPort(targetHost, strconv.Itoa(int(dstPort))))
	if err != nil {
		return
	}
	uc, err := net.DialUDP("udp", nil, raddr)
	if err != nil {
		return
	}
	defer uc.Close()
	MarkUDPDSCP(uc)

	stats.ActiveUDP.Add(1)
	stats.TotalUDP.Add(1)
	defer stats.ActiveUDP.Add(-1)

	done := make(chan struct{})
	// target UDP -> carrier
	go func() {
		defer close(done)
		buf := make([]byte, 65535)
		var hdr [2]byte
		for {
			_ = uc.SetReadDeadline(time.Now().Add(60 * time.Second))
			n, err := uc.Read(buf)
			if err != nil {
				_ = carrier.Close()
				return
			}
			binary.BigEndian.PutUint16(hdr[:], uint16(n))
			_ = carrier.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if _, err := carrier.Write(hdr[:]); err != nil {
				return
			}
			if _, err := carrier.Write(buf[:n]); err != nil {
				return
			}
			stats.BytesTX.Add(int64(n))
		}
	}()

	// carrier -> target UDP
	var lenBuf [2]byte
	rbuf := make([]byte, 65535)
	for {
		_ = carrier.SetReadDeadline(time.Now().Add(60 * time.Second))
		if _, err := io.ReadFull(carrier, lenBuf[:]); err != nil {
			break
		}
		dlen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if dlen == 0 || dlen > len(rbuf) {
			break
		}
		if _, err := io.ReadFull(carrier, rbuf[:dlen]); err != nil {
			break
		}
		if _, err := uc.Write(rbuf[:dlen]); err != nil {
			break
		}
		stats.BytesRX.Add(int64(dlen))
	}
	_ = uc.Close()
	<-done
}
