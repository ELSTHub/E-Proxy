//go:build !linux

package proxy

import "net"

// ResolveMAC is only implemented on Linux via the kernel neighbour table.
func ResolveMAC(ip net.IP) string {
	return ""
}
