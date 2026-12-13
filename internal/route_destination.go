// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only

package internal

import (
	"fmt"
	"net"
	"strconv"
)

type routeDestination struct {
	IP        net.IP
	Zone      string
	Interface *net.Interface
}

type routeInterfaceResolver func(string) (*net.Interface, error)

func resolveRouteDestination(destination *net.IPAddr, interfaceName string, ipv6 bool) (routeDestination, error) {
	return resolveRouteDestinationWithResolver(destination, interfaceName, ipv6, routeInterfaceByNameOrIndex)
}

func resolveRouteDestinationWithResolver(destination *net.IPAddr, interfaceName string, ipv6 bool, resolveInterface routeInterfaceResolver) (routeDestination, error) {
	if destination == nil || destination.IP == nil {
		return routeDestination{}, fmt.Errorf("traceroute target resolved to an invalid IP address")
	}

	ipv6Address := destination.IP.To16()
	if ipv6Address == nil {
		return routeDestination{}, fmt.Errorf("traceroute target resolved to an invalid IP address")
	}
	ipv4Address := destination.IP.To4()
	if ipv6 && ipv4Address != nil {
		return routeDestination{}, fmt.Errorf("traceroute target %s does not match the requested IPv6 family", destination.IP)
	}
	if !ipv6 && ipv4Address == nil {
		return routeDestination{}, fmt.Errorf("traceroute target %s does not match the requested IPv4 family", destination.IP)
	}

	ip := append(net.IP(nil), ipv6Address...)
	if ipv4Address != nil {
		ip = append(net.IP(nil), ipv4Address...)
	}
	linkLocal := ipv6 && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast())
	if destination.Zone != "" && !linkLocal {
		return routeDestination{}, fmt.Errorf("IPv6 zone %q is only valid for a link-local traceroute target", destination.Zone)
	}

	var zoneInterface, selectedInterface *net.Interface
	if destination.Zone != "" {
		if resolveInterface == nil {
			return routeDestination{}, fmt.Errorf("cannot resolve IPv6 zone %q without an interface resolver", destination.Zone)
		}
		var err error
		zoneInterface, err = resolveInterface(destination.Zone)
		if err != nil {
			return routeDestination{}, fmt.Errorf("resolve IPv6 zone %q: %w", destination.Zone, err)
		}
		if err := validateRouteInterface(zoneInterface); err != nil {
			return routeDestination{}, fmt.Errorf("resolve IPv6 zone %q: %w", destination.Zone, err)
		}
		selectedInterface = zoneInterface
	}

	if interfaceName != "" {
		if resolveInterface == nil {
			return routeDestination{}, fmt.Errorf("cannot resolve interface %q without an interface resolver", interfaceName)
		}
		requestedInterface, err := resolveInterface(interfaceName)
		if err != nil {
			return routeDestination{}, fmt.Errorf("resolve traceroute interface %q: %w", interfaceName, err)
		}
		if err := validateRouteInterface(requestedInterface); err != nil {
			return routeDestination{}, fmt.Errorf("resolve traceroute interface %q: %w", interfaceName, err)
		}
		if zoneInterface != nil && zoneInterface.Index != requestedInterface.Index {
			return routeDestination{}, fmt.Errorf("IPv6 zone %q conflicts with requested interface %q", destination.Zone, interfaceName)
		}
		selectedInterface = requestedInterface
	}

	zone := destination.Zone
	if linkLocal {
		if selectedInterface == nil {
			return routeDestination{}, fmt.Errorf("IPv6 link-local traceroute target %s requires a zone or --interface", ip)
		}
		if zone == "" {
			zone = selectedInterface.Name
		}
	}

	return routeDestination{IP: ip, Zone: zone, Interface: selectedInterface}, nil
}

func routeInterfaceByNameOrIndex(identifier string) (*net.Interface, error) {
	iface, err := net.InterfaceByName(identifier)
	if err == nil {
		return iface, nil
	}

	index, parseErr := strconv.Atoi(identifier)
	if parseErr != nil {
		return nil, fmt.Errorf("find interface by name: %w", err)
	}
	if index < 1 {
		return nil, fmt.Errorf("interface index must be greater than zero")
	}
	iface, indexErr := net.InterfaceByIndex(index)
	if indexErr != nil {
		return nil, fmt.Errorf("find interface by index %d: %w", index, indexErr)
	}
	return iface, nil
}

func validateRouteInterface(iface *net.Interface) error {
	if iface == nil || iface.Index < 1 || iface.Name == "" {
		return fmt.Errorf("interface is unavailable")
	}
	return nil
}

func routeSourceAddress(iface *net.Interface, destination net.IP) (net.IP, error) {
	if err := validateRouteInterface(iface); err != nil {
		return nil, err
	}
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("read addresses for interface %s: %w", iface.Name, err)
	}
	return selectRouteSourceAddress(addresses, destination)
}

func selectRouteSourceAddress(addresses []net.Addr, destination net.IP) (net.IP, error) {
	if destination == nil || destination.To16() == nil {
		return nil, fmt.Errorf("destination is not a valid IP address")
	}
	destinationIPv4 := destination.To4()
	destinationLinkLocal := destination.IsLinkLocalUnicast() || destination.IsLinkLocalMulticast()
	destinationLoopback := destination.IsLoopback()
	var fallback net.IP

	for _, address := range addresses {
		var candidate net.IP
		var subnet *net.IPNet
		switch value := address.(type) {
		case *net.IPNet:
			candidate = value.IP
			subnet = value
		case *net.IPAddr:
			candidate = value.IP
		default:
			continue
		}

		if destinationIPv4 != nil {
			candidate = candidate.To4()
		} else if candidate.To4() == nil {
			candidate = candidate.To16()
		} else {
			candidate = nil
		}
		if candidate == nil || candidate.IsUnspecified() || candidate.IsMulticast() ||
			candidate.IsLinkLocalUnicast() != destinationLinkLocal || candidate.IsLoopback() != destinationLoopback {
			continue
		}

		candidate = append(net.IP(nil), candidate...)
		if subnet != nil && subnet.Contains(destination) {
			return candidate, nil
		}
		if fallback == nil {
			fallback = candidate
		}
	}
	if fallback != nil {
		return fallback, nil
	}

	family := "IPv6"
	if destinationIPv4 != nil {
		family = "IPv4"
	}
	return nil, fmt.Errorf("interface has no %s source address suitable for destination %s", family, destination)
}
