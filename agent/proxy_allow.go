package agent

import (
	"strings"
)

// Proxy allow-list.
//
// The scope check is fail-closed: a host that cannot be matched against the
// engagement's assets is blocked. That is correct for targets, but it also
// blocks the operator's own egress proxy (`curl -x 127.0.0.1:8080`), which is a
// relay rather than a target. This list lets such relays through without
// weakening the target check: the proxy host is matched exactly against the
// configured entries, and everything else still has to be in scope.
//
// Entries are "host", "host:port" or a bare IP, case-insensitive. An empty list
// keeps the strict fail-closed behaviour.

// proxyAllowSet is the process-wide allow-list, replaced wholesale when the
// server pushes a new setting. Read on every check so a change applies mid-run.
var proxyAllowSet = func() []string { return nil }

// SetProxyAllowList installs the resolver used by the scope check. Passing nil
// restores strict behaviour (no proxy is exempt).
func SetProxyAllowList(fn func() []string) {
	if fn == nil {
		proxyAllowSet = func() []string { return nil }
		return
	}
	proxyAllowSet = fn
}

// proxyAllowed reports whether host (or host:port) is a configured relay.
// Matching is exact against the normalized entry list; a parent-domain match is
// deliberately not offered, because a relay is a single known endpoint.
func proxyAllowed(candidate string) bool {
	c := strings.ToLower(strings.TrimSpace(candidate))
	if c == "" {
		return false
	}
	cHost := hostOf(c)
	for _, raw := range proxyAllowSet() {
		e := strings.ToLower(strings.TrimSpace(raw))
		if e == "" {
			continue
		}
		if c == e {
			return true
		}
		if cHost != "" && (cHost == e || hostOf(e) == cHost) {
			return true
		}
	}
	return false
}

// parseProxyAllowList splits the stored setting (comma or whitespace separated)
// into normalized entries.
func parseProxyAllowList(raw string) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' '
	}) {
		f = strings.ToLower(strings.TrimSpace(f))
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}
