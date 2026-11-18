package agent

import (
	"net"
	"regexp"
	"strings"
)

// extractCommandTargets pulls the network destinations out of one Bash command
// line so the worker's pre-tool hook can check them against the task's scan
// scope. It is deliberately biased: a token that merely LOOKS like a host also
// comes back (and is then denied), while pure local work must come back empty —
// echo/ls/cat of a local file/mkdir/python script runs are everyday actions and
// blocking them would stop the agent entirely.
//
// What is deliberately NOT a target: flags (-o, --data), local paths
// (/etc/passwd, ./x, C:\x), and anything given to a local-file tool
// (grep/cat/ls/…) as a bare word.
func extractCommandTargets(cmd string) []string {
	return extractCommandTargetsIn(cmd, "")
}

// extractCommandTargetsIn is extractCommandTargets plus the file-content pass:
// a segment that reads a local file outside scopeRoot also contributes the hosts
// written in that file (see scope_extract_file.go).
func extractCommandTargetsIn(cmd, scopeRoot string) []string {
	raw := strings.TrimSpace(cmd)
	if raw == "" {
		return nil
	}
	// Shell syntax is normalized first (single &, command substitution, shell
	// wrappers, control chars): see scope_shell.go. Anything the normalizer
	// cannot resolve comes back as an "unknown:*" marker that no allow-list can
	// match, so the command is denied rather than judged from a half-read line.
	f := scopeNormalize(raw, scopeRoot)
	// A compound command is evaluated segment by segment so the per-segment
	// local-tool rule ("grep -o '1.2.3.4' out.log") doesn't hide a real target
	// living in a sibling segment ("curl http://x | grep ...").
	out := append([]string(nil), f.unknown...)
	for _, seg := range reCmdSplit.Split(f.text, -1) {
		out = append(out, extractSegmentTargets(seg)...)
		out = append(out, extractFileTargets(seg, scopeRoot)...)
	}
	// The unknown markers are already in out: dedupeTargets keeps them (they are
	// plain lowercase strings), and every marker is unmatched by any allow list.
	return dedupeTargets(out)
}

func extractSegmentTargets(seg string) []string {
	seg = strings.TrimSpace(seg)
	if seg == "" {
		return nil
	}
	verb := reSegmentVerb.FindStringSubmatch(seg)
	if verb == nil {
		return nil
	}
	head := strings.ToLower(verb[1])
	if strings.ContainsAny(head, `/\`) && !isPathVerb(head) {
		// The segment head is a file path (`i1991; python probe.py` split at the
		// quote's ';'): nothing in it names a destination, only its arguments can.
		return nil
	}
	if localOnlyVerbs[head] {
		return nil
	}
	q := stripQuotes(seg)
	// A parameter expansion inside a URL or bare host makes the destination
	// unknowable (`http://${!HOSTVAR}`): flag it, then blank the word so the
	// regexes cannot assemble a plausible half-host from it.
	if detectShellExpansions(stripQuotes(seg)) != nil && reExpansionInURL.MatchString(q) {
		q = reParamExpansion.ReplaceAllString(q, " unknown.expansion ")
	}

	var out []string
	add := func(s string) {
		s = strings.Trim(strings.TrimSpace(s), `"'`)
		if s == "" || skipHostToken(s) {
			return
		}
		out = append(out, normalizeHostToken(s))
	}

	for _, m := range reURL.FindAllStringSubmatch(q, -1) {
		add(m[1])
	}
	for _, m := range reSchemeRel.FindAllStringSubmatch(q, -1) {
		add(m[1])
	}
	for _, m := range reUserAtBare.FindAllStringSubmatch(q, -1) {
		add(m[1])
	}
	for _, m := range reHostPort.FindAllStringSubmatch(q, -1) {
		if !isHostish(m[1]) {
			continue
		}
		add(m[1])
	}
	// `-x=evil.example.net`, `--resolve host:443:evil.example.net`: hosts glued
	// to an option name or a colon after '=' never reach the regexes above.
	for _, m := range reEqGluedHost.FindAllStringSubmatch(q, -1) {
		if isFileExtensionToken(strings.ToLower(m[1])) {
			continue
		}
		add(m[1])
	}
	// `-x=evil.example.net`: the '=' form glued to a short/long option had no
	// separator before the '=', so the pass above (which needs ^ or space) and
	// the host:port regex both missed it.
	for _, m := range reOptEqHost.FindAllStringSubmatch(q, -1) {
		add(m[1])
	}
	if !localOnlyVerbs[head] && hostVerbs[head] {
		// Every bare argument of a network verb: "-sV evil.example.net" must be
		// caught even when nothing else in the segment looks host-shaped.
		for _, f := range hostOperands(q) {
			if isHostish(strings.Trim(f, `"'`)) {
				add(f)
				continue
			}
			// The permissive dotted pass skips flags, but a file name after a
			// redirect (`> page.html`) must stay local like any other path.
			if skipHostToken(strings.Trim(f, `"'`)) {
				continue
			}
			add(f)
		}
		if isShellVerb(head) {
			// The operand of a native shell is a script whose destination the
			// top-level scan cannot read (`$CMD`, `$(...)` in a file): unknown.
			for _, f := range segmentOperands(q) {
				f = strings.Trim(f, `"'`)
				if f == "" || strings.ContainsAny(f, "$`%") {
					out = append(out, unknownDyn)
					break
				}
			}
		}
	}
	return out
}

// isPathVerb reports a head that is a program path rather than a file argument
// (`/usr/bin/curl`, `curl.exe`, `C:\tools\nmap.exe`): those are verbs and keep
// the whole-line scan.
func isPathVerb(head string) bool {
	base := head
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	return hostVerbs[base] || localOnlyVerbs[base] || shellWrappers[base] != (shellWrapper{})
}

// segmentOperands returns the word-split operands of one segment as written,
// skipping the verb, its flags, wrapped-paren script bodies and every token that
// carries a path, URL or substitution (those are handled by the regex pass).
// Host-shape filtering is the caller's job: the bare-host pass and the shell
// script check need different views of the same operands.
func segmentOperands(seg string) []string {
	fields := strings.Fields(seg)
	if len(fields) < 2 {
		return nil
	}
	var out []string
	skipParenBody := false
	skipNext := false
	redirNext := false
	for _, f := range fields[1:] {
		if skipParenBody {
			if strings.Contains(f, ")") {
				skipParenBody = false
			}
			continue
		}
		if strings.HasPrefix(f, "(") {
			if !strings.Contains(f, ")") {
				skipParenBody = true
			}
			continue
		}
		// A redirect/tee/Set-Content target is a path, never a destination:
		// `> page.html`, `-o index.html`, `-OutFile g2.out`.
		if redirNext {
			redirNext = false
			continue
		}
		if isFileTargetToken(f) {
			redirNext = true
			continue
		}
		if skipNext {
			skipNext = false
			continue
		}
		if r := strings.Trim(f, `"'`); r != "" && r[len(r)-1] == '`' {
			// PowerShell's line-continuation backtick: the next word is an
			// operand again, not a continuation of this one.
			skipNext = true
		}
		if strings.HasPrefix(f, "-") && !reEqGluedHost.MatchString(f) {
			continue
		}
		if strings.ContainsAny(f, "/?&;|><`") {
			continue
		}
		out = append(out, f)
	}
	return out
}

// isFileTargetToken reports the tokens that introduce a local write target.
func isFileTargetToken(f string) bool {
	l := strings.ToLower(strings.TrimLeft(strings.Trim(f, `"'`), "-"))
	if l == ">" || l == ">>" || l == "1>" || l == "1>>" || l == "2>" || l == "2>>" ||
		l == "|" || l == "tee" || l == "out-file" {
		return true
	}
	switch l {
	case "-o", "--output", "-of", "-oN", "-oX", "-oG", "-oA", "-oj", "-ox",
		"-outfile", "-outputfile":
		return true
	}
	return strings.HasSuffix(l, "set-content") || strings.HasSuffix(l, "add-content") ||
		strings.HasSuffix(l, "writealltext") || strings.HasSuffix(l, "appendalltext")
}

// hostOperands narrows segmentOperands to the ones that name a destination.
func hostOperands(seg string) []string {
	var kept []string
	for _, f := range segmentOperands(seg) {
		f = strings.Trim(f, `"'`)
		if f == "" || strings.Contains(f, "=") {
			continue
		}
		if isHostish(f) {
			kept = append(kept, f)
			continue
		}
		// A bare dotted name may still carry the option's punctuation around it
		// (`--resolve a.com:443:evil.example.net`), which is why this pass uses
		// the permissive dotted shape; URL paths are excluded above.
		kept = append(kept, reAnyDottedHost.FindAllString(f, -1)...)
	}
	return kept
}

// isShellVerb lists the shells whose -c operand is code, not a destination.
// They stay in hostVerbs (so a bare `evil.example.net` operand is still caught)
// but their script operand needs the unknown-on-indirection rule.
func isShellVerb(v string) bool {
	switch v {
	case "sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh":
		return true
	}
	return false
}

// reachableBareHost reports the last bare argument of a network verb
// ("nmap -sV scanme.example.com", "nc host.example.com 80") when it looks like
// a host. Options and their values are skipped.
func reachableBareHost(seg string) string {
	fields := strings.Fields(seg)
	last := ""
	for i := 1; i < len(fields); i++ {
		f := fields[i]
		if strings.HasPrefix(f, "-") {
			continue
		}
		if isHostish(f) {
			last = f
		}
	}
	return last
}

var (
	reURL        = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]{1,15}://([^\s/:'"|<>]+)`)
	reSchemeRel  = regexp.MustCompile(`(?:^|[\s=('"])//([a-z0-9][a-z0-9.-]*\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?`)
	reUserAtBare = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})`)
	reHostPort   = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3}|\[[0-9a-fA-F:]+\]|[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}):\d{1,5}\b`)
	reIPv4       = regexp.MustCompile(`^\d{1,3}(?:\.\d{1,3}){3}$`)
	reTLD        = regexp.MustCompile(`^[A-Za-z]{2,24}$`)

	// reEqGluedHost catches `--proxy=evil.example.net` values (space or start).
	reEqGluedHost = regexp.MustCompile(`(?:^|[\s=])([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,24})(?:[:/]|$)`)
	// reOptEqHost catches the `-x=evil.example.net` short-option form.
	reOptEqHost = regexp.MustCompile(`-{1,2}[A-Za-z][A-Za-z0-9-]*=([A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,24})`)
	// reAnyDottedHost is the permissive dotted-name shape for operands of network
	// verbs only (never for URL paths, where "x.bin" is a file).
	reAnyDottedHost = regexp.MustCompile(`\b[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24}\b`)
	// reExpansionInURL detects a ${…}/%x% parameter inside a URL or host word.
	reExpansionInURL = regexp.MustCompile(`(?:://|\b)[^/\s]*\$\{`)

	reCmdSplit    = regexp.MustCompile(`[;\n]|\|\||&&|\|`)
	reSegmentVerb = regexp.MustCompile(`^[\(\{]?\s*([A-Za-z0-9_.\-/\\:]+)`)
)

// localOnlyVerbs never leave this machine on their own: their bare arguments are
// file names / patterns / text, so a segment starting with one contributes no
// bare host. Explicit URLs in the same segment are still extracted.
var localOnlyVerbs = map[string]bool{
	"echo": true, "printf": true, "ls": true, "dir": true, "cat": true, "less": true, "more": true,
	"head": true, "tail": true, "grep": true, "egrep": true, "fgrep": true, "rg": true, "ag": true,
	"sed": true, "awk": true, "sort": true, "uniq": true, "wc": true, "cut": true, "tr": true,
	"mkdir": true, "rmdir": true, "rm": true, "cp": true, "mv": true, "touch": true, "chmod": true,
	"chown": true, "cd": true, "pwd": true, "find": true, "which": true, "where": true,
	"env": true, "export": true, "sleep": true, "true": true, "false": true, "go": true, "pytest": true,
	"tree": true, "du": true, "df": true, "stat": true, "file": true, "basename": true, "dirname": true,
	"tee": true, "xargs": true, "jq": true, "yq": true, "date": true, "whoami": true, "uname": true,
	"type": true, "set": true,
}

// hostVerbs speak a network protocol even without a scheme, so a bare URL-ish
// argument is a destination rather than a file.
var hostVerbs = map[string]bool{
	"curl": true, "wget": true, "nmap": true, "nc": true, "ncat": true, "netcat": true, "telnet": true,
	"ssh": true, "scp": true, "sftp": true, "ftp": true, "httpie": true, "http": true, "https": true,
	"httpx": true, "ping": true, "traceroute": true, "dig": true, "nslookup": true, "host": true,
	"whois": true, "openssl": true, "socat": true, "masscan": true, "nikto": true, "ffuf": true,
	"gobuster": true, "wfuzz": true, "dirb": true, "sqlmap": true, "nuclei": true, "whatweb": true,
	"wpscan": true, "enum4linux": true, "crackmapexec": true, "nxc": true, "smbclient": true,
	"ldapsearch": true, "redis-cli": true, "mongo": true, "psql": true, "mysql": true,
	// Shells: their bare operand may be a destination (`pwsh evil.example.net`),
	// and their whole script is walked by the wrapper rule in scope_shell.go.
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "cmd": true,
	"cmd.exe": true, "powershell": true, "powershell.exe": true, "pwsh": true,
	"iex": true, "invoke-expression": true,
}

// skipHostToken rejects strings that reached the host regexes but are clearly
// not destinations: paths, flags, prose, and bare single labels.
//
// A leading '-' is only a flag when the rest of the token is not host-shaped:
// proxy/DNS options carry a destination as their value ("curl -x evil.com"),
// and dropping every '-' token let that value escape the check entirely. Plain
// flags (--help, -sS, -oN) are still skipped.
func skipHostToken(s string) bool {
	l := strings.ToLower(s)
	if l == "" || strings.HasPrefix(l, "/") || strings.HasPrefix(l, "./") ||
		strings.HasPrefix(l, "../") || strings.HasPrefix(l, `.\`) {
		return true
	}
	if strings.HasPrefix(l, "-") {
		return !isHostish(strings.TrimLeft(l, "-"))
	}
	if strings.ContainsAny(s, `\/`) || isFileExtensionToken(l) || strings.HasSuffix(l, ".sh") {
		return true
	}
	if strings.HasSuffix(l, ".py") || strings.HasSuffix(l, ".md") || strings.HasSuffix(l, ".go") ||
		strings.HasSuffix(l, ".js") || strings.HasSuffix(l, ".ts") || strings.HasSuffix(l, ".log") {
		return true
	}
	return !isHostish(s)
}

// fileExtensionHosts are the file-name suffixes that recur in ordinary recon
// output (index.html, g2.out, feed.xml, urllib.request) but are not TLDs a scan
// target would carry. A token ending in one of them is a file, never a host.
var fileExtensionHosts = map[string]bool{
	".txt": true, ".json": true, ".html": true, ".htm": true, ".xml": true, ".out": true,
	".csv": true, ".yaml": true, ".yml": true, ".conf": true, ".ini": true, ".cfg": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".pdf": true,
	".zip": true, ".tar": true, ".gz": true, ".bak": true, ".sql": true, ".db": true,
	".request": true, ".response": true, ".pcap": true, ".inc": true,
}

// isFileExtensionToken reports a token that ends in a known file extension, or
// whose last label is a file suffix generic enough that no scan target uses it
// as a TLD (`urllib.request`).
func isFileExtensionToken(l string) bool {
	if fileExtensionHosts[extensionOf(l)] {
		return true
	}
	last := l[strings.LastIndex(l, ".")+1:]
	return last == "request" || last == "pyc"
}

// extensionOf returns the ".ext" tail of a token ("" when it has no dot).
func extensionOf(l string) string {
	if i := strings.LastIndex(l, "."); i >= 0 {
		return l[i:]
	}
	return ""
}

// isHostish reports whether s is an IPv4/IPv6 literal or a dotted domain name.
func isHostish(s string) bool {
	s = strings.TrimSpace(strings.Trim(s, `"'()[],;`))
	if s == "" {
		return false
	}
	if reIPv4.MatchString(s) {
		ip := net.ParseIP(s)
		return ip != nil
	}
	if strings.HasPrefix(s, "[") || strings.Contains(s, ":") {
		return net.ParseIP(strings.Trim(s, "[]")) != nil
	}
	if net.ParseIP(s) != nil {
		return false
	}
	if !strings.Contains(s, ".") || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ".") {
		return false
	}
	tld := s[strings.LastIndex(s, ".")+1:]
	return reTLD.MatchString(tld)
}

// normalizeHostToken keeps the host portion (drops scheme path/userinfo/port) so
// targetAllowed compares like with like.
func normalizeHostToken(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.Index(s, "]"); i >= 0 {
			return s[:i+1]
		}
	}
	if i := strings.LastIndex(s, ":"); i >= 0 {
		s = s[:i]
	}
	return strings.ToLower(s)
}

// stripQuotes removes quote characters but keeps their contents: a URL wrapped
// in '…' is still a destination.
func stripQuotes(s string) string {
	return strings.NewReplacer(`"`, " ", `'`, " ", "`", " ").Replace(s)
}

func dedupeTargets(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, t := range in {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
	}
	return out
}

// deniedTargets returns the command targets that fall outside allow (fail
// closed: a non-empty target list with an empty allow list denies everything).
func deniedTargets(cmd string, allow []string) []string {
	return deniedTargetsIn(cmd, allow, "")
}

// deniedTargetsIn is deniedTargets with a working-directory exclusion for the
// file-content pass: files inside scopeRoot are the agent's own artifacts.
func deniedTargetsIn(cmd string, allow []string, scopeRoot string) []string {
	var denied []string
	for _, t := range extractCommandTargetsIn(cmd, scopeRoot) {
		if targetAllowed(t, allow) {
			continue
		}
		// An operator-configured egress proxy is a relay, not a target: let it
		// through without widening the engagement scope. Everything else still
		// has to be in scope.
		if proxyAllowed(t) {
			continue
		}
		denied = append(denied, t)
	}
	return denied
}
