package sysenv

// The default-route lookup shared by the Unix readers (linux.go, darwin.go).
// No build tag: it uses only the net package.

import "net"

// routeProbeAddr is in 192.0.2.0/24, a documentation range: the route lookup
// follows the default route, and the address is never contacted (connecting a
// UDP socket sends nothing). 198.18.0.0/15 is avoided on purpose: TUN clients
// use it for fake IPs.
const routeProbeAddr = "192.0.2.1:53"

// kernelRouteSource asks the kernel which local IPv4 address a packet to the
// internet would leave from. Connecting a UDP socket sends nothing but runs
// the full route lookup, including policy rules and scoped routes (wg-quick,
// sing-box and Clash TUN use their own routing tables, which the main table
// does not show). It returns nil if there is no route.
func kernelRouteSource() net.IP {
	c, err := net.Dial("udp4", routeProbeAddr)
	if err != nil {
		return nil
	}
	defer c.Close()
	if a, ok := c.LocalAddr().(*net.UDPAddr); ok {
		return a.IP
	}
	return nil
}

// routeFromSource returns the route through the adapter that owns local.
func routeFromSource(ads []Adapter, local net.IP) (Route, bool) {
	if local == nil {
		return Route{}, false
	}
	for _, a := range ads {
		for _, ip := range a.IPv4 {
			if local.String() == ip {
				rt := Route{Known: true, IfIndex: a.Index, IfName: a.Name, IfDesc: a.Description, ViaTunnel: a.TunLike}
				if len(a.Gateway) > 0 {
					rt.NextHop = a.Gateway[0]
				}
				return rt, true
			}
		}
	}
	return Route{}, false
}

// routeByGateway is the fallback: the adapter that is up and has a default
// gateway, with the lowest metric.
func routeByGateway(ads []Adapter) (Route, bool) {
	best := -1
	var bestMetric uint32
	for i, a := range ads {
		if len(a.Gateway) > 0 && a.Up && (best < 0 || a.Metric < bestMetric) {
			best, bestMetric = i, a.Metric
		}
	}
	if best < 0 {
		return Route{}, false
	}
	a := ads[best]
	return Route{Known: true, IfIndex: a.Index, IfName: a.Name, IfDesc: a.Description, ViaTunnel: a.TunLike, NextHop: a.Gateway[0]}, true
}
