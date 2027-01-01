//go:build !linux

package transport

import "net"

// MarkUDPDSCP is a no-op on non-Linux targets so cross-platform builds always succeed.
func MarkUDPDSCP(_ *net.UDPConn) {}
