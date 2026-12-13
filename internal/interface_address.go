// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"fmt"
	"net"
	"strings"
)

func interfaceLocalIP(iface *net.Interface, target string, ipv4, ipv6 bool) (net.IP, error) {
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("read addresses for interface %s: %w", iface.Name, err)
	}

	targetIP := net.ParseIP(strings.SplitN(target, "%", 2)[0])
	var targetIPs []net.IP
	if targetIP != nil {
		targetIPs = []net.IP{targetIP}
	} else {
		targetIPs, err = net.LookupIP(target)
		if err != nil {
			return nil, fmt.Errorf("resolve target %s to select interface address: %w", target, err)
		}
	}
	return selectInterfaceIP(addresses, targetIPs, ipv4, ipv6)
}

func selectInterfaceIP(addresses []net.Addr, targetIPs []net.IP, ipv4, ipv6 bool) (net.IP, error) {
	for _, targetIP := range targetIPs {
		if targetIP == nil || ipv4 && targetIP.To4() == nil || ipv6 && targetIP.To4() != nil {
			continue
		}
		for _, address := range addresses {
			var localIP net.IP
			switch value := address.(type) {
			case *net.IPNet:
				localIP = value.IP
			case *net.IPAddr:
				localIP = value.IP
			default:
				continue
			}
			if localIP == nil || localIP.To16() == nil {
				continue
			}
			if localIPv4, targetIPv4 := localIP.To4(), targetIP.To4(); localIPv4 != nil && targetIPv4 != nil {
				return append(net.IP(nil), localIPv4...), nil
			} else if localIPv4 == nil && targetIPv4 == nil {
				return append(net.IP(nil), localIP.To16()...), nil
			}
		}
	}
	return nil, fmt.Errorf("interface has no address matching the target IP family")
}
