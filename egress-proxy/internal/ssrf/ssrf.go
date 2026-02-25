package ssrf

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
)

var errBlockedHost = errors.New("blocked_host")

func ResolveAndFilter(ctx context.Context, host string) ([]netip.Addr, error) {
	addrs, err := ResolveRaw(ctx, host)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, ip := range addrs {
		if IsBlockedIP(ip) {
			return nil, errBlockedHost
		}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, errors.New("dns_failed")
	}
	return out, nil
}

func ResolveRaw(ctx context.Context, host string) ([]netip.Addr, error) {
	if host == "" {
		return nil, errors.New("invalid_host")
	}
	lower := strings.ToLower(strings.TrimSpace(host))
	if lower == "localhost" || strings.HasSuffix(lower, ".local") {
		return nil, errBlockedHost
	}
	if ip := net.ParseIP(lower); ip != nil {
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			return nil, errors.New("invalid_ip")
		}
		return []netip.Addr{addr}, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, lower)
	if err != nil || len(addrs) == 0 {
		return nil, errors.New("dns_failed")
	}
	out := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		ip, ok := netip.AddrFromSlice(addr.IP)
		if !ok {
			continue
		}
		out = append(out, ip)
	}
	if len(out) == 0 {
		return nil, errors.New("dns_failed")
	}
	return out, nil
}

func IsBlockedIP(addr netip.Addr) bool {
	if !addr.IsGlobalUnicast() {
		return true
	}
	if addr.IsLoopback() || addr.IsPrivate() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
		return true
	}
	if addr.IsMulticast() || addr.IsUnspecified() || addr.IsInterfaceLocalMulticast() {
		return true
	}
	return false
}

func IsBlockedHostError(err error) bool {
	return errors.Is(err, errBlockedHost)
}
