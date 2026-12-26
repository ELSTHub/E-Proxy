//go:build linux

package proxy

import (
	"net"
	"strings"

	"github.com/vishvananda/netlink"
)

// ResolveMAC returns the L2 address for ip using the kernel neighbour table.
// When the destination is routed through a gateway (i.e. not on-link), the
// neighbour entry would be the gateway MAC, so an empty string is returned.
func ResolveMAC(ip net.IP) string {
	if ip == nil {
		return ""
	}
	family := netlink.FAMILY_V4
	if ip.To4() == nil {
		family = netlink.FAMILY_V6
	}

	routes, err := netlink.RouteGet(ip)
	if err != nil || len(routes) == 0 {
		return ""
	}
	route := routes[0]
	if route.Gw != nil {
		return ""
	}

	neighs, err := netlink.NeighList(route.LinkIndex, family)
	if err != nil {
		return ""
	}
	for _, n := range neighs {
		if n.IP != nil && n.IP.Equal(ip) && len(n.HardwareAddr) > 0 {
			return strings.ToLower(n.HardwareAddr.String())
		}
	}
	return ""
}
