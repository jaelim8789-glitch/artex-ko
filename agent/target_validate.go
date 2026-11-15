package agent

import (
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
)

// External scanners (nmap, nuclei) receive their targets as command-line
// arguments, so a target that starts with "-" is an OPTION to the binary, not a
// destination: `-oN;/tmp/x` makes nmap write a file, `--template-url` makes
// nuclei fetch attacker templates, and a bare "-" reads from stdin. Go's
// exec.Command does no shell expansion, so the risk is argument injection, not
// shell injection — and it is closed by validating the shape of every target
// before it reaches the argument vector.

// reHostname is RFC 1123: labels of 1..63 alphanumerics/hyphens, no leading or
// trailing hyphen, dot-separated, trailing root dot optional.
var reHostname = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*\.?$`)

// reTargetScheme is the allow-list of URL schemes a scan target may carry.
var reTargetScheme = regexp.MustCompile(`^(?i)(https?|wss?)://`)

// validateScanTarget accepts an IP literal, an RFC 1123 hostname(±port), or an
// http(s)/ws(s) URL whose host is one of those. Everything else — options, shell
// metacharacters, spaces, credentials, odd schemes, empty strings — is refused.
func validateScanTarget(t string) error {
	t = strings.TrimSpace(t)
	if t == "" {
		return fmt.Errorf("빈 대상")
	}
	if strings.HasPrefix(t, "-") {
		return fmt.Errorf("'-' 로 시작하는 대상은 허용되지 않습니다: %q", t)
	}
	// Bracketed IPv6 is legitimate; the metacharacter set below excludes only
	// what has meaning to a shell or an option parser. Spaces are refused
	// because a scanner argv entry must be one word.
	if strings.ContainsAny(t, " \t\r\n\x00;&|`$<>(){}'\"\\") {
		return fmt.Errorf("대상에 허용되지 않는 문자가 있습니다: %q", t)
	}
	host := t
	if i := strings.Index(t, "://"); i >= 0 {
		if !reTargetScheme.MatchString(t) {
			return fmt.Errorf("허용되지 않는 URL 스킴입니다(http/https/ws/wss 만 허용): %q", t)
		}
		u, err := url.Parse(t)
		if err != nil || u.Host == "" {
			return fmt.Errorf("URL 을 해석할 수 없습니다: %q", t)
		}
		if u.User != nil {
			return fmt.Errorf("URL 에 사용자 정보(userinfo)는 허용되지 않습니다: %q", t)
		}
		host = u.Host
	}
	return validateTargetHost(host, t)
}

// validateTargetHost validates the authority component of a target.
func validateTargetHost(host, full string) error {
	if host == "" {
		return fmt.Errorf("호스트가 비어 있습니다: %q", full)
	}
	if strings.HasPrefix(host, "[") {
		// IPv6 literal, optionally with :port.
		end := strings.Index(host, "]")
		if end < 0 {
			return fmt.Errorf("IPv6 대상을 해석할 수 없습니다: %q", full)
		}
		if net.ParseIP(host[1:end]) == nil {
			return fmt.Errorf("IPv6 대상을 해석할 수 없습니다: %q", full)
		}
		rest := host[end+1:]
		if rest == "" {
			return nil
		}
		if !strings.HasPrefix(rest, ":") || !validPortText(rest[1:]) {
			return fmt.Errorf("대상 포트를 해석할 수 없습니다: %q", full)
		}
		return nil
	}
	h, port := host, ""
	if i := strings.LastIndex(host, ":"); i >= 0 {
		h, port = host[:i], host[i+1:]
		if !validPortText(port) {
			return fmt.Errorf("대상 포트를 해석할 수 없습니다: %q", full)
		}
	}
	if net.ParseIP(h) != nil {
		return nil
	}
	if !reHostname.MatchString(h) {
		return fmt.Errorf("호스트/IP 형식이 아닙니다: %q", full)
	}
	return nil
}

// validPortText accepts 1..65535 in decimal only.
func validPortText(p string) bool {
	if p == "" || len(p) > 5 {
		return false
	}
	n := 0
	for _, r := range p {
		if r < '0' || r > '9' {
			return false
		}
		n = n*10 + int(r-'0')
	}
	return n >= 1 && n <= 65535
}

// validateScanTargets validates every target and returns the offending ones.
func validateScanTargets(targets []string) error {
	var bad []string
	for _, t := range targets {
		if err := validateScanTarget(t); err != nil {
			bad = append(bad, err.Error())
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("%s", strings.Join(bad, "; "))
	}
	return nil
}

// safeArgvTarget is the last gate before exec.Command: it re-checks a single
// argument that is about to be placed in a scanner's argv.
func safeArgvTarget(t string) (string, error) {
	if err := validateScanTarget(t); err != nil {
		return "", err
	}
	return t, nil
}
