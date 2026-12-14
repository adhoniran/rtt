// SPDX-FileCopyrightText: 2026 Adhoniran Gomes
// SPDX-License-Identifier: GPL-3.0-only
// SPDX-FileNotice:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, version 3 of the License only.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU General Public License for more details.
//
// You should have received a copy of the GNU General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.

package internal

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/mdlayher/ndp"
	"golang.org/x/net/ipv6"
)

type ndpClient interface {
	SetReadDeadline(time.Time) error
	WriteTo(ndp.Message, *ipv6.ControlMessage, netip.Addr) error
	ReadFrom() (ndp.Message, *ipv6.ControlMessage, netip.Addr, error)
	Close() error
}

type ndpProbeResult struct {
	Hardware   net.HardwareAddr
	RTT        time.Duration
	CacheEntry bool
}

type ndpNeighborCacheEntry struct {
	Hardware net.HardwareAddr
	State    uint32
}

var (
	errNDPNeighborEvidenceUncorrelated         = errors.New("neighbor evidence cannot be correlated to this probe")
	errNDPAdvertisementMissingLinkLayerAddress = errors.New("Neighbor Advertisement has no target link-layer address")
	errNDPAdvertisementInvalidLinkLayerAddress = errors.New("Neighbor Advertisement has an invalid target link-layer address")
)

type ndpProber interface {
	Probe(context.Context, netip.Addr, time.Duration) (ndpProbeResult, error)
	Close() error
}

func RunNDP(ctx context.Context, cfg *AppConfig, reporter ProbeReporter) (runErr error) {
	target, err := resolveIPv6(cfg.Target)
	if err != nil {
		return fmt.Errorf("resolve IPv6 target: %w", err)
	}
	if err := validateNDPAddress(target); err != nil {
		return err
	}

	iface, localIP, err := findNDPInterface(target, cfg.Interface)
	if err != nil {
		return fmt.Errorf("determine NDP interface: %w", err)
	}
	if err := validateNDPNeighbor(target, localIP, iface.Name); err != nil {
		return err
	}
	if target.IsLinkLocalUnicast() {
		target = target.WithZone(iface.Name)
	}

	prober, sourceIP, err := newNDPProber(iface, localIP)
	if err != nil {
		return fmt.Errorf("initialize NDP probe: %w", err)
	}
	defer func() {
		if err := prober.Close(); err != nil {
			runErr = errors.Join(runErr, fmt.Errorf("close NDP probe: %w", err))
		}
	}()

	probeTarget := formatProbeTarget(cfg.Target, target.String())
	sizeBytes, hasSize := ndpMessageSize(iface)
	sizeKind := ""
	if hasSize {
		sizeKind = "NDP message"
	}
	reportProbe(reporter, ProbeEvent{Kind: ProbeStarted, Protocol: "NDP", Target: probeTarget, Address: target.String(), SourceIP: sourceIP.String(), Interface: iface.Name})

	delay := time.Duration(cfg.Delay) * time.Second
	if delay <= 0 {
		delay = time.Second
	}
	ticker := time.NewTicker(delay)
	defer ticker.Stop()

	stats := newProbeStats(cfg.Jitter)
	finish := func() {
		reportProbe(reporter, ProbeEvent{Kind: ProbeFinished, Protocol: "NDP", Summary: stats.summary(probeTarget, "NDP")})
	}

	for cfg.Count == 0 || stats.attempted < cfg.Count {
		select {
		case <-ctx.Done():
			finish()
			return nil
		default:
		}

		stats.recordAttempt()
		sequence := stats.attempted
		result, err := prober.Probe(ctx, target, time.Duration(cfg.Timeout)*time.Millisecond)
		if err != nil {
			if ctx.Err() != nil {
				finish()
				return nil
			}
			outcome, probeErr := ndpProbeFailure(err)
			resultSizeBytes := sizeBytes
			resultSizeKind := sizeKind
			resultSizeKnown := hasSize
			if result.CacheEntry {
				resultSizeBytes = 0
				resultSizeKind = ""
				resultSizeKnown = false
			}
			if probeErr != nil {
				resultSizeBytes = 0
				resultSizeKind = ""
				resultSizeKnown = false
			}
			reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "NDP", Target: probeTarget, Sequence: sequence, Outcome: outcome, Err: probeErr, SizeBytes: resultSizeBytes, SizeKind: resultSizeKind, SizeKnown: resultSizeKnown, MAC: result.Hardware.String(), CacheEntry: result.CacheEntry})
			if cfg.Beep {
				SM.Play(Failure)
			}
		} else {
			stats.recordSuccess(result.RTT)
			reportProbe(reporter, ProbeEvent{Kind: ProbeResult, Protocol: "NDP", Target: probeTarget, Sequence: sequence, Outcome: "neighbor response", RTT: result.RTT, MAC: result.Hardware.String(), SizeBytes: sizeBytes, SizeKind: sizeKind, SizeKnown: hasSize, Success: true})
			if cfg.Beep {
				SM.Play(Success)
			}
			if cfg.StopAfter > 0 && stats.received >= cfg.StopAfter {
				finish()
				return nil
			}
		}

		if cfg.Count > 0 && stats.attempted >= cfg.Count {
			break
		}
		select {
		case <-ctx.Done():
			finish()
			return nil
		case <-ticker.C:
		}
	}

	finish()
	return nil
}

func resolveIPv6(host string) (netip.Addr, error) {
	host = strings.TrimPrefix(strings.TrimSuffix(host, "]"), "[")
	if addr, err := netip.ParseAddr(host); err == nil {
		if !addr.Is6() || addr.Is4In6() {
			return netip.Addr{}, fmt.Errorf("%q is not an IPv6 address", host)
		}
		return addr, nil
	}

	addresses, err := net.DefaultResolver.LookupNetIP(context.Background(), "ip6", host)
	if err != nil {
		return netip.Addr{}, err
	}
	for _, addr := range addresses {
		if addr.Is6() && !addr.Is4In6() {
			return addr, nil
		}
	}
	return netip.Addr{}, fmt.Errorf("no IPv6 address found for %s", host)
}

func validateNDPAddress(target netip.Addr) error {
	if !target.Is6() || target.Is4In6() {
		return fmt.Errorf("NDP requires an IPv6 target")
	}
	if target.IsUnspecified() || target.IsMulticast() || target.IsLoopback() {
		return fmt.Errorf("NDP target %s must be a non-loopback IPv6 unicast address", target)
	}
	return nil
}

func validateNDPNeighbor(target, localIP netip.Addr, interfaceName string) error {
	if target.WithZone("") == localIP.WithZone("") {
		return fmt.Errorf("NDP target %s is assigned to local interface %s", target, interfaceName)
	}
	return nil
}

func findNDPInterface(target netip.Addr, interfaceName string) (*net.Interface, netip.Addr, error) {
	var iface *net.Interface
	if zone := target.Zone(); zone != "" {
		zoneInterface, err := networkInterfaceByZone(zone)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		if interfaceName != "" {
			requestedInterface, err := net.InterfaceByName(interfaceName)
			if err != nil {
				return nil, netip.Addr{}, err
			}
			if requestedInterface.Index != zoneInterface.Index {
				return nil, netip.Addr{}, fmt.Errorf("target zone %q does not match interface %q", zone, interfaceName)
			}
			iface = requestedInterface
		} else {
			iface = zoneInterface
		}
	} else if interfaceName != "" {
		var err error
		iface, err = net.InterfaceByName(interfaceName)
		if err != nil {
			return nil, netip.Addr{}, err
		}
	} else {
		if target.IsLinkLocalUnicast() {
			return nil, netip.Addr{}, fmt.Errorf("link-local NDP targets require --interface or an address zone (%%interface)")
		}
		var err error
		iface, err = findNDPRouteInterface(target)
		if err != nil {
			return nil, netip.Addr{}, err
		}
	}

	localIP, onLink, err := localIPv6ForTarget(iface, target)
	if err != nil {
		return nil, netip.Addr{}, err
	}
	if !onLink {
		return nil, netip.Addr{}, fmt.Errorf("target %s is not on the local link for interface %s; NDP only discovers directly connected neighbors", target, iface.Name)
	}
	return iface, localIP, nil
}

func networkInterfaceByZone(zone string) (*net.Interface, error) {
	iface, err := net.InterfaceByName(zone)
	if err == nil {
		return iface, nil
	}
	index, indexErr := strconv.Atoi(zone)
	if indexErr != nil {
		return nil, fmt.Errorf("find interface for IPv6 zone %q: %w", zone, err)
	}
	iface, indexErr = net.InterfaceByIndex(index)
	if indexErr != nil {
		return nil, fmt.Errorf("find interface for IPv6 zone %q: %w", zone, indexErr)
	}
	return iface, nil
}

func findNDPRouteInterface(target netip.Addr) (*net.Interface, error) {
	connection, err := net.DialUDP("udp6", nil, &net.UDPAddr{
		IP:   net.IP(target.AsSlice()),
		Port: 9,
		Zone: target.Zone(),
	})
	if err != nil {
		return nil, fmt.Errorf("determine route to %s: %w", target, err)
	}
	localAddress, ok := connection.LocalAddr().(*net.UDPAddr)
	if !ok {
		addressType := fmt.Sprintf("%T", connection.LocalAddr())
		closeErr := connection.Close()
		if closeErr != nil {
			return nil, fmt.Errorf("unexpected route source address %s; close route probe: %w", addressType, closeErr)
		}
		return nil, fmt.Errorf("unexpected route source address %s", addressType)
	}
	localIP, ok := netip.AddrFromSlice(localAddress.IP)
	if !ok {
		if err := connection.Close(); err != nil {
			return nil, fmt.Errorf("parse route source address and close route probe: %w", err)
		}
		return nil, fmt.Errorf("invalid IPv6 route source address %s", localAddress.IP)
	}
	if err := connection.Close(); err != nil {
		return nil, fmt.Errorf("close route probe: %w", err)
	}

	interfaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	for i := range interfaces {
		addresses, err := interfaceIPv6Addresses(&interfaces[i])
		if err != nil {
			return nil, err
		}
		for _, address := range addresses {
			if address == localIP {
				return &interfaces[i], nil
			}
		}
	}
	return nil, fmt.Errorf("interface for IPv6 route source %s not found", localIP)
}

func localIPv6ForTarget(iface *net.Interface, target netip.Addr) (netip.Addr, bool, error) {
	addresses, err := iface.Addrs()
	if err != nil {
		return netip.Addr{}, false, fmt.Errorf("read addresses for interface %s: %w", iface.Name, err)
	}
	for _, address := range addresses {
		ipnet, ok := address.(*net.IPNet)
		if !ok {
			continue
		}
		localIP, ok := netip.AddrFromSlice(ipnet.IP)
		if !ok || !localIP.Is6() || localIP.Is4In6() {
			continue
		}
		prefixLength, bits := ipnet.Mask.Size()
		if bits != 128 || prefixLength < 0 {
			continue
		}
		prefix := netip.PrefixFrom(localIP, prefixLength)
		if prefix.Contains(target.WithZone("")) {
			return localIP, true, nil
		}
	}
	return netip.Addr{}, false, nil
}

func interfaceIPv6Addresses(iface *net.Interface) ([]netip.Addr, error) {
	addresses, err := iface.Addrs()
	if err != nil {
		return nil, fmt.Errorf("read addresses for interface %s: %w", iface.Name, err)
	}
	var result []netip.Addr
	for _, address := range addresses {
		ipnet, ok := address.(*net.IPNet)
		if !ok {
			continue
		}
		ip, ok := netip.AddrFromSlice(ipnet.IP)
		if ok && ip.Is6() && !ip.Is4In6() {
			result = append(result, ip)
		}
	}
	return result, nil
}

func ndpMessageSize(iface *net.Interface) (int, bool) {
	request := &ndp.NeighborSolicitation{TargetAddress: netip.IPv6Loopback()}
	if len(iface.HardwareAddr) > 0 {
		request.Options = []ndp.Option{&ndp.LinkLayerAddress{
			Direction: ndp.Source,
			Addr:      iface.HardwareAddr,
		}}
	}
	message, err := ndp.MarshalMessage(request)
	if err != nil {
		return 0, false
	}
	return len(message), true
}

func sendNDPRequest(ctx context.Context, client ndpClient, target netip.Addr, iface *net.Interface, timeout time.Duration) (net.HardwareAddr, time.Duration, error) {
	return sendNDPRequestWithClock(ctx, client, target, iface, timeout, time.Now)
}

func sendNDPRequestWithClock(ctx context.Context, client ndpClient, target netip.Addr, iface *net.Interface, timeout time.Duration, now func() time.Time) (net.HardwareAddr, time.Duration, error) {
	started := now()
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	target = target.WithZone("")
	group, err := ndp.SolicitedNodeMulticast(target)
	if err != nil {
		return nil, 0, fmt.Errorf("calculate solicited-node multicast address: %w", err)
	}
	request := &ndp.NeighborSolicitation{TargetAddress: target}
	if len(iface.HardwareAddr) > 0 {
		request.Options = []ndp.Option{&ndp.LinkLayerAddress{
			Direction: ndp.Source,
			Addr:      iface.HardwareAddr,
		}}
	}
	var hardware net.HardwareAddr
	var invalidAdvertisementErr error
	err = readWithContextFunc(ctx, timeout, client.SetReadDeadline, func() error {
		controlMessage := &ipv6.ControlMessage{HopLimit: ndp.HopLimit, IfIndex: iface.Index}
		if err := client.WriteTo(request, controlMessage, group); err != nil {
			return fmt.Errorf("send Neighbor Solicitation: %w", err)
		}
		for {
			message, controlMessage, source, readErr := client.ReadFrom()
			if readErr != nil {
				return readErr
			}
			hardwareAddress, validationErr, matched := validateNDPAdvertisement(message, controlMessage, source, target, iface)
			if !matched {
				continue
			}
			if validationErr != nil {
				invalidAdvertisementErr = validationErr
				continue
			}
			hardware = hardwareAddress
			return nil
		}
	})
	if err != nil {
		if isNDPTimeout(err) && ctx.Err() == nil && invalidAdvertisementErr != nil {
			return nil, 0, invalidAdvertisementErr
		}
		return nil, now().Sub(started), err
	}
	return hardware, now().Sub(started), nil
}

func validateNDPAdvertisement(message ndp.Message, controlMessage *ipv6.ControlMessage, source, target netip.Addr, iface *net.Interface) (net.HardwareAddr, error, bool) {
	advertisement, ok := message.(*ndp.NeighborAdvertisement)
	if !ok || !advertisement.Solicited || advertisement.TargetAddress.WithZone("") != target.WithZone("") {
		return nil, nil, false
	}
	if controlMessage == nil {
		if ndpReceiveMetadataAvailable() {
			return nil, nil, false
		}
	} else if controlMessage.HopLimit != ndp.HopLimit || controlMessage.IfIndex != iface.Index {
		return nil, nil, false
	}
	if !source.IsValid() || !source.Is6() || source.Is4In6() || source.IsUnspecified() || source.IsMulticast() {
		return nil, nil, false
	}
	for _, option := range advertisement.Options {
		linkLayerAddress, ok := option.(*ndp.LinkLayerAddress)
		if !ok || linkLayerAddress.Direction != ndp.Target {
			continue
		}
		if len(linkLayerAddress.Addr) == 0 {
			return nil, errNDPAdvertisementMissingLinkLayerAddress, true
		}
		if len(iface.HardwareAddr) > 0 && len(linkLayerAddress.Addr) != len(iface.HardwareAddr) {
			return nil, errNDPAdvertisementInvalidLinkLayerAddress, true
		}
		return append(net.HardwareAddr(nil), linkLayerAddress.Addr...), nil, true
	}
	return nil, errNDPAdvertisementMissingLinkLayerAddress, true
}

func classifyNDPTimeout(initialEntry ndpNeighborCacheEntry, initialFound bool, currentEntry ndpNeighborCacheEntry, currentFound bool, timeoutErr error) (ndpProbeResult, error) {
	if currentFound {
		if initialFound && initialEntry.State == currentEntry.State && bytes.Equal(initialEntry.Hardware, currentEntry.Hardware) {
			return ndpProbeResult{Hardware: append(net.HardwareAddr(nil), initialEntry.Hardware...), CacheEntry: true}, timeoutErr
		}
		return uncorrelatedNDPResult(currentEntry.Hardware)
	}
	return ndpProbeResult{}, timeoutErr
}

func isNDPTimeout(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var networkError net.Error
	return errors.As(err, &networkError) && networkError.Timeout()
}

func uncorrelatedNDPResult(hardware net.HardwareAddr) (ndpProbeResult, error) {
	return ndpProbeResult{Hardware: append(net.HardwareAddr(nil), hardware...)}, errNDPNeighborEvidenceUncorrelated
}

func ndpProbeFailure(err error) (string, error) {
	if errors.Is(err, errNDPNeighborEvidenceUncorrelated) {
		return "neighbor evidence unconfirmed", nil
	}
	if errors.Is(err, errNDPAdvertisementMissingLinkLayerAddress) {
		return "advertisement missing link-layer address", nil
	}
	if errors.Is(err, errNDPAdvertisementInvalidLinkLayerAddress) {
		return "advertisement invalid link-layer address", nil
	}
	if isNDPTimeout(err) {
		return "response unconfirmed", nil
	}
	return "probe error", err
}
