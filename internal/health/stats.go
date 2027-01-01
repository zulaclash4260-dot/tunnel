package health

import (
	"runtime"
	"sync/atomic"
	"time"
)

type Stats struct {
	StartedAt     time.Time
	ActiveTCP     atomic.Int64
	ActiveUDP     atomic.Int64
	TotalTCP      atomic.Int64
	TotalUDP      atomic.Int64
	IdlePool      atomic.Int64
	InFlightPool  atomic.Int64
	BytesRX       atomic.Int64
	BytesTX       atomic.Int64
	UDPDroppedOld atomic.Int64
	AuthFailures  atomic.Int64
	LastPMTUMTU   atomic.Int64
	RXMbps        atomic.Int64 // fixed-point * 100 (e.g. 12620 = 126.20 Mbps)
	TXMbps        atomic.Int64 // fixed-point * 100
}

func NewStats() *Stats {
	s := &Stats{StartedAt: time.Now()}
	go s.sampler()
	return s
}

func (s *Stats) sampler() {
	tk := time.NewTicker(time.Second)
	var prevRX, prevTX int64
	for range tk.C {
		rx := s.BytesRX.Load()
		tx := s.BytesTX.Load()
		drx := rx - prevRX
		dtx := tx - prevTX
		prevRX, prevTX = rx, tx
		s.RXMbps.Store((drx * 8 * 100) / 1_000_000)
		s.TXMbps.Store((dtx * 8 * 100) / 1_000_000)
	}
}

type Snapshot struct {
	UptimeSec     int64   `json:"uptime_sec"`
	ActiveTCP     int64   `json:"active_tcp"`
	ActiveUDP     int64   `json:"active_udp"`
	TotalTCP      int64   `json:"total_tcp"`
	TotalUDP      int64   `json:"total_udp"`
	IdlePool      int64   `json:"idle_pool"`
	InFlightPool  int64   `json:"in_flight_pool"`
	BytesRX       int64   `json:"bytes_rx"`
	BytesTX       int64   `json:"bytes_tx"`
	RXMbps        float64 `json:"rx_mbps"`
	TXMbps        float64 `json:"tx_mbps"`
	UDPDroppedOld int64   `json:"udp_dropped_stale"`
	AuthFailures  int64   `json:"auth_failures"`
	LastPMTUMTU   int64   `json:"last_pmtu_mtu"`
	Goroutines    int     `json:"goroutines"`
	MemAllocMB    float64 `json:"mem_alloc_mb"`
}

func (s *Stats) Snapshot() Snapshot {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return Snapshot{
		UptimeSec:     int64(time.Since(s.StartedAt).Seconds()),
		ActiveTCP:     s.ActiveTCP.Load(),
		ActiveUDP:     s.ActiveUDP.Load(),
		TotalTCP:      s.TotalTCP.Load(),
		TotalUDP:      s.TotalUDP.Load(),
		IdlePool:      s.IdlePool.Load(),
		InFlightPool:  s.InFlightPool.Load(),
		BytesRX:       s.BytesRX.Load(),
		BytesTX:       s.BytesTX.Load(),
		RXMbps:        float64(s.RXMbps.Load()) / 100.0,
		TXMbps:        float64(s.TXMbps.Load()) / 100.0,
		UDPDroppedOld: s.UDPDroppedOld.Load(),
		AuthFailures:  s.AuthFailures.Load(),
		LastPMTUMTU:   s.LastPMTUMTU.Load(),
		Goroutines:    runtime.NumGoroutine(),
		MemAllocMB:    float64(m.Alloc) / (1024 * 1024),
	}
}
