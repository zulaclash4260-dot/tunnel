package health

import (
	"context"
	"log"
	"os/exec"
	"runtime"
	"strconv"
	"time"
)

// StartPMTUMonitor runs a low-budget Path MTU discovery probe every 15 minutes
// (strictly < 10 KB per check, zero flood) using Linux DF pings (`ping -M do -s`).
// It records the discovered MTU into Stats and logs warnings when PMTU shrinks.
func StartPMTUMonitor(ctx context.Context, peerIP string, stats *Stats) {
	if peerIP == "" || runtime.GOOS != "linux" {
		return
	}
	go func() {
		probeOnce := func() {
			// Candidate ICMP payloads -> IP MTU = payload + 28
			for _, payload := range []int{1472, 1420, 1372, 1320, 1280, 1252, 1200} {
				pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
				cmd := exec.CommandContext(pctx, "ping", "-c", "1", "-W", "1", "-M", "do", "-s", strconv.Itoa(payload), peerIP)
				err := cmd.Run()
				cancel()
				if err == nil {
					mtu := int64(payload + 28)
					prev := stats.LastPMTUMTU.Swap(mtu)
					if prev != 0 && prev != mtu {
						log.Printf("pmtu: peer %s path MTU changed %d -> %d (recommended TCP MSS <= %d)", peerIP, prev, mtu, mtu-52)
					} else if prev == 0 {
						log.Printf("pmtu: peer %s initial path MTU=%d (recommended TCP MSS <= %d)", peerIP, mtu, mtu-52)
					}
					return
				}
			}
		}
		probeOnce()
		tk := time.NewTicker(15 * time.Minute)
		defer tk.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tk.C:
				probeOnce()
			}
		}
	}()
}
