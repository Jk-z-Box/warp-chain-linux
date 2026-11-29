package config

import (
	"net/netip"
	"strings"
)

// NormalizeStringSlice trims entries, removes empty values, and deduplicates preserving order.
func NormalizeStringSlice(items []string, upper bool) []string {
	if len(items) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if upper {
			s = strings.ToUpper(s)
		}
		if _, ok := seen[s]; ok {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out
}

func canonicalIPEntry(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", false
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", false
		}
		return p.Masked().String(), true
	}
	s = strings.Trim(s, "[]")
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	return addr.String(), true
}

// IsSingleIP returns true when entry is a valid standalone IP (not a CIDR).
func IsSingleIP(entry string) bool {
	s := strings.TrimSpace(strings.Trim(entry, "[]"))
	if s == "" || strings.Contains(s, "/") {
		return false
	}
	_, err := netip.ParseAddr(s)
	return err == nil
}

// MatchesIPOrCIDR returns true if ip matches any exact IP or CIDR in list.
func MatchesIPOrCIDR(ip string, list []string) bool {
	if len(list) == 0 {
		return false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(strings.Trim(ip, "[]")))
	if err != nil {
		return false
	}
	for _, entry := range list {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			if p, err := netip.ParsePrefix(s); err == nil && p.Contains(addr) {
				return true
			}
			continue
		}
		if eAddr, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil && eAddr == addr {
			return true
		}
	}
	return false
}

// NormalizeThreeLists canonicalizes, deduplicates, and enforces strict mutual exclusivity
// across the three cfnat-style IP lists with priority:
// ip_blacklist > force_test_list > exempt_list.
func NormalizeThreeLists(blacklist, forceTest, exempt []string) (bl, ft, ex []string) {
	blSet := make(map[string]struct{}, len(blacklist))
	var blPrefixes []netip.Prefix
	bl = make([]string, 0, len(blacklist))
	for _, raw := range blacklist {
		canon, ok := canonicalIPEntry(raw)
		if !ok {
			continue
		}
		if _, exists := blSet[canon]; exists {
			continue
		}
		blSet[canon] = struct{}{}
		bl = append(bl, canon)
		if p, err := netip.ParsePrefix(canon); err == nil {
			blPrefixes = append(blPrefixes, p)
		}
	}

	coveredByBlacklist := func(canon string) bool {
		if _, exists := blSet[canon]; exists {
			return true
		}
		if !strings.Contains(canon, "/") {
			if addr, err := netip.ParseAddr(canon); err == nil {
				for _, p := range blPrefixes {
					if p.Contains(addr) {
						return true
					}
				}
			}
		}
		return false
	}

	ftSet := make(map[string]struct{}, len(forceTest))
	var ftPrefixes []netip.Prefix
	ft = make([]string, 0, len(forceTest))
	for _, raw := range forceTest {
		canon, ok := canonicalIPEntry(raw)
		if !ok || coveredByBlacklist(canon) {
			continue
		}
		if _, exists := ftSet[canon]; exists {
			continue
		}
		ftSet[canon] = struct{}{}
		ft = append(ft, canon)
		if p, err := netip.ParsePrefix(canon); err == nil {
			ftPrefixes = append(ftPrefixes, p)
		}
	}

	coveredByHigher := func(canon string) bool {
		if coveredByBlacklist(canon) {
			return true
		}
		if _, exists := ftSet[canon]; exists {
			return true
		}
		if !strings.Contains(canon, "/") {
			if addr, err := netip.ParseAddr(canon); err == nil {
				for _, p := range ftPrefixes {
					if p.Contains(addr) {
						return true
					}
				}
			}
		}
		return false
	}

	exSet := make(map[string]struct{}, len(exempt))
	ex = make([]string, 0, len(exempt))
	for _, raw := range exempt {
		canon, ok := canonicalIPEntry(raw)
		if !ok || coveredByHigher(canon) {
			continue
		}
		if _, exists := exSet[canon]; exists {
			continue
		}
		exSet[canon] = struct{}{}
		ex = append(ex, canon)
	}

	return bl, ft, ex
}
