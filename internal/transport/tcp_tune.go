package transport

import (
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"zlmk-tunnel/internal/health"
)

var (
	localIPCounter uint32
	copyBufPool    = sync.Pool{
		New: func() any {
			b := make([]byte, 128*1024)
			return &b
		},
	}
)

// TuneTCP sets TCP_NODELAY and 15s keepalives while leaving kernel autotuning (up to 64MB) active.
func TuneTCP(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(15 * time.Second)
	}
}

// DialTarget connects to the real foreign service. When targetHost == "127.0.0.1",
// it rotates source IP across 127.0.0.1..127.0.0.64 to bypass Linux's 64K ephemeral port ceiling.
func DialTarget(targetHost string, dstPort uint16) (net.Conn, error) {
	addr := net.JoinHostPort(targetHost, strconv.Itoa(int(dstPort)))
	var d net.Dialer
	d.Timeout = 5 * time.Second
	if targetHost == "127.0.0.1" {
		idx := (atomic.AddUint32(&localIPCounter, 1) % 64) + 1
		d.LocalAddr = &net.TCPAddr{IP: net.IPv4(127, 0, 0, byte(idx))}
	}
	c, err := d.Dial("tcp", addr)
	if err != nil && d.LocalAddr != nil {
		c, err = net.DialTimeout("tcp", addr, 5*time.Second)
	}
	if err == nil {
		TuneTCP(c)
	}
	return c, err
}

// Splice bidirectionally copies bytes between user/service and carrier while recording RX/TX telemetry.
func Splice(localConn, carrierConn net.Conn, stats *health.Stats) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn, counter *atomic.Int64) {
		defer wg.Done()
		bp := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bp)
		n, _ := io.CopyBuffer(dst, src, *bp)
		if counter != nil && n > 0 {
			counter.Add(n)
		}
		if cw, ok := dst.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = dst.SetDeadline(time.Now())
		}
	}
	go cp(carrierConn, localConn, &stats.BytesTX)
	go cp(localConn, carrierConn, &stats.BytesRX)
	wg.Wait()
	_ = localConn.Close()
	_ = carrierConn.Close()
}
