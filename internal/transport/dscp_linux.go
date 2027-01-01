//go:build linux

package transport

import (
	"net"
	"syscall"
)

// MarkUDPDSCP marks a UDP socket with DSCP EF (Expedited Forwarding = 46 << 2 = 0xB8)
// so interactive gaming/voice traffic is prioritized ahead of bulk TCP downloads by Linux qdiscs.
func MarkUDPDSCP(uc *net.UDPConn) {
	rc, err := uc.SyscallConn()
	if err != nil {
		return
	}
	_ = rc.Control(func(fd uintptr) {
		_ = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_TOS, 0xB8)
	})
}
