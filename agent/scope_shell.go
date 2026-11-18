package agent

import (
	"encoding/base64"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Shell syntax the scope check must peer through. The old splitter only knew
// ; | || && and treated everything else as literal text, so `curl a.com &
// curl evil.com`, `echo $(curl evil.com)` and `sh -c 'curl evil.com'` all
// slipped past the target extraction while the shell still ran every piece.
//
// Design: this is not a shell parser, and it does not try to be one. Every
// construct it cannot resolve with certainty is reported as a synthetic
// "unknown" destination no allow-list can match, so the command is blocked
// (fail closed) instead of being judged from a half-read line.

// Synthetic targets used for constructs whose destination cannot be proven.
// None of them is host-shaped, so targetAllowed always denies them.
const (
	unknownSubst     = "unknown:command-substitution"
	unknownDyn       = "unknown:dynamic-command"
	unknownExpansion = "unknown:shell-expansion"
	unknownWrapper   = "unknown:shell-wrapper"
	unknownEncoding  = "unknown:encoding-or-control-char"
)

// maxScopeDepth is the recursion budget for substitutions and wrappers.
const maxScopeDepth = 8

// scopeFindings is the outcome of one command normalization pass.
type scopeFindings struct {
	// text is the normalized command with substitutions and wrapper scripts
	// spliced next to their origin, so the regular target scan sees every
	// destination.
	text string
	// unknown holds one synthetic marker per construct that could not be
	// resolved. Non-empty = block.
	unknown []string
}

// scopeNormalize rewrites cmd into the form the target scan understands.
//
//  1. NFKC + control-character stripping (fullwidth ｃｕｒｌ, NUL, CR→LF).
//  2. Shell-wrapper unwrapping (sh -c / cmd /c / powershell -Command|-EncodedCommand
//     / pwsh -c) by bounded recursion on the inner script.
//  3. Command substitution ($(…), backticks) parsed recursively.
//  4. Splitting at &, &&, |, ||, ;, line breaks, \(, and PowerShell {…} blocks.
//  5. Backslash-escaped characters made literal so `curl a\.com` stays one token.
//
// scopeRoot rides along so the recursion keeps the same file-content exclusion.
func scopeNormalize(cmd, scopeRoot string) scopeFindings {
	budget := maxScopeDepth + wrapperHops(cmd)
	return scopeNormalizeDepth(norm.NFKC.String(cmd), scopeRoot, 0, budget)
}

// wrapperHops counts how many shell-wrapper prefixes the command literally
// contains. They are pre-spent from the depth budget so a legitimate deep
// `sh -c 'sh -c …'` run is still analyzed, while nesting beyond maxScopeDepth
// real levels still fails closed.
func wrapperHops(cmd string) int {
	n := 0
	for _, seg := range splitShellSegments(norm.NFKC.String(cmd)) {
		fields := strings.Fields(seg)
		if len(fields) > 0 {
			if _, ok := shellWrappers[wrapperVerb(fields[0])]; ok {
				n++
			}
		}
	}
	if n > 16 {
		n = 16
	}
	return n
}

// detectShellExpansions, and never a verb that swallows the line.
func scopeNormalizeDepth(text, scopeRoot string, depth, budget int) scopeFindings {
	if depth > budget {
		return scopeFindings{text: text, unknown: []string{unknownSubst}}
	}
	clean, badControl := stripControlAndEscapes(text)
	f := scopeFindings{}
	if badControl {
		f.unknown = append(f.unknown, unknownEncoding)
	}
	// Expansions are checked on the raw (still-wrapped) text: `${URL:-$(…)}`
	// loses its operator once the substitution is inlined.
	f.unknown = append(f.unknown, detectShellExpansions(clean)...)

	// Pass A: shell wrappers — the inner script is parsed recursively.
	segs, unk := unwrapShellWrappers(clean, scopeRoot, depth, budget)
	f.unknown = append(f.unknown, unk...)

	// Pass B: command substitution inside every segment.
	kept := make([]string, 0, len(segs))
	for _, seg := range segs {
		body, unk := inlineSubstitutions(seg, scopeRoot, depth, budget)
		f.unknown = append(f.unknown, unk...)
		kept = append(kept, body)
	}

	// Segments are rejoined with ';' (not a space): an inlined substitution and
	// the following command must stay separate segments, otherwise a leading
	// local-only verb (echo/cat) swallows the whole line in the scan below.
	f.text = strings.Join(kept, "; ")
	if detectDynamicCommand(kept) {
		f.unknown = append(f.unknown, unknownDyn)
	}
	return f
}

var reCR = regexp.MustCompile(`\r\n?`)

// stripControlAndEscapes folds CR to LF, blanks backslash-escaped characters
// behind a placeholder (so a quoted/escaped destination stays one token), drops
// every other control character (a NUL can hide a verb from any regex and from
// the shell's own word splitting) and reports whether it had to.
func stripControlAndEscapes(s string) (string, bool) {
	s = reCR.ReplaceAllString(s, "\n")
	var b strings.Builder
	unknown := false
	rs := []rune(s)
	for i := 0; i < len(rs); i++ {
		r := rs[i]
		if r == '\\' && i+1 < len(rs) {
			switch rs[i+1] {
			case ' ', '\t':
				b.WriteRune(escapedSpace)
				i++
				continue
			default:
				b.WriteRune(r)
				continue
			}
		}
		if r == '\n' || r == '\t' || r == escapedSpace {
			b.WriteRune(r)
			continue
		}
		if unicode.IsControl(r) || (r >= '\u0080' && r <= '\u009f') ||
			r == '\u200b' || r == '\ufeff' || r == '\u2028' || r == '\u2029' {
			unknown = true
			continue
		}
		b.WriteRune(r)
	}
	return b.String(), unknown
}

// escapedSpace is the in-band placeholder for a backslash-escaped space. It is
// a letter so the glued token survives the segment split and still matches.
const escapedSpace = 'x'

// shellWrapper is the set of programs that take a nested script as argument:
// `sh -c '<script>'`, `cmd /c "<script>"`, `powershell -Command …`.
type shellWrapper struct{}

var shellWrappers = map[string]shellWrapper{
	"sh": {}, "bash": {}, "zsh": {}, "dash": {}, "ksh": {}, "busybox": {}, "ash": {},
	"cmd": {}, "cmd.exe": {},
	"powershell": {}, "powershell.exe": {}, "pwsh": {},
}

// shFlags are the wrappers that take a script argument after -c.
var shFamily = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "dash": true, "ksh": true, "busybox": true, "ash": true,
}

// pwshScriptFlags are the PowerShell flags that introduce a script.
var pwshScriptFlags = map[string]bool{
	"-c": true, "-command": true, "-enc": true, "-encodedcommand": true,
}

// pwshEncodedFlags are the flags whose argument is base64.
var pwshEncodedFlags = map[string]bool{"-enc": true, "-encodedcommand": true}

// unwrapShellWrappers splits the text into segments and, for every segment that
// begins with a wrapper, replaces it with the recursively parsed inner script
// (prefixed by the wrapper name so `powershell` is still scanned as a network
// verb if it was one).
func unwrapShellWrappers(text, scopeRoot string, depth, budget int) ([]string, []string) {
	segs := splitShellSegments(text)
	out := make([]string, 0, len(segs))
	var unknown []string
	for _, seg := range segs {
		fields := strings.Fields(seg)
		if len(fields) == 0 {
			continue
		}
		verb := wrapperVerb(fields[0])
		if _, ok := shellWrappers[verb]; !ok {
			out = append(out, seg)
			continue
		}
		script, state := wrapperScript(verb, fields[1:])
		if state == wrapperEncoded {
			if dec, ok := decodePowerShellEncoded(script); ok {
				script, state = dec, wrapperOK
			} else {
				unknown = append(unknown, unknownEncoding)
				out = append(out, verb)
				continue
			}
		}
		if state != wrapperOK || strings.TrimSpace(script) == "" {
			unknown = append(unknown, unknownWrapper)
			out = append(out, verb)
			continue
		}
		if depth > budget {
			unknown = append(unknown, unknownSubst)
			out = append(out, script)
			continue
		}
		inner := scopeNormalizeDepth(script, scopeRoot, depth+1, budget)
		unknown = append(unknown, inner.unknown...)
		out = append(out, verb+" "+inner.text)
	}
	return out, unknown
}

type wrapperState int

const (
	wrapperNone wrapperState = iota
	wrapperOK
	wrapperEncoded
)

// wrapperVerb lowercases the leading token and drops a path prefix.
func wrapperVerb(tok string) string {
	tok = strings.ToLower(strings.Trim(tok, `"'([{`))
	if i := strings.LastIndexAny(tok, `/\`); i >= 0 {
		tok = tok[i+1:]
	}
	return tok
}

// wrapperScript locates the nested script inside a wrapper's arguments.
//
// Ambiguity is a normal outcome: a wrapper without a script flag, or one whose
// script is only built at run time, reports wrapperNone so the caller blocks.
func wrapperScript(verb string, args []string) (string, wrapperState) {
	lower := make([]string, len(args))
	for i, a := range args {
		lower[i] = strings.ToLower(a)
	}
	if shFamily[verb] {
		for i, a := range args {
			if lower[i] == "-c" {
				return strings.Join(args[i+1:], " "), wrapperOK
			}
			// Grouped short flags (-xec, -ec): only a leading bare flag run
			// counts; anything after a non-flag argument is the script's own.
			if i > 0 && !strings.HasPrefix(a, "-") {
				break
			}
			if isGroupedC(a) {
				return strings.Join(args[i+1:], " "), wrapperOK
			}
		}
		return "", wrapperNone
	}
	for i, a := range lower {
		if a == "/c" {
			return strings.Join(args[i+1:], " "), wrapperOK
		}
		if verb == "cmd" || verb == "cmd.exe" {
			if strings.HasPrefix(a, "/c") && len(a) > 2 {
				return args[i][2:], wrapperOK
			}
		}
		if pwshScriptFlags[a] {
			rest := strings.Join(args[i+1:], " ")
			if pwshEncodedFlags[a] {
				return rest, wrapperEncoded
			}
			return rest, wrapperOK
		}
	}
	return "", wrapperNone
}

// isGroupedC reports a grouped short-flag run that contains c (`-xec`, `-ec`,
// `--` excluded, values excluded).
func isGroupedC(a string) bool {
	if len(a) < 2 || a[0] != '-' || a[1] == '-' {
		return false
	}
	for _, r := range a[1:] {
		if r < 'a' || r > 'z' {
			return false
		}
	}
	return strings.ContainsRune(a[1:], 'c')
}

// splitShellSegments cuts a command line at every separator a POSIX or Windows
// shell honours: & (background), &&, |, ||, ;, line breaks, and a lone \( or a
// leading {cmd} block (cmd/PowerShell script syntax). Redirections `2>&1`,
// `&>file` and `>&2` are not separators and stay intact.
func splitShellSegments(s string) []string {
	var out []string
	start := 0
	flush := func(end int) {
		if end < start {
			return
		}
		if seg := strings.TrimSpace(s[start:end]); seg != "" {
			out = append(out, unwrapScriptBlock(seg)...)
		}
	}
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			// Inside a quoted string a separator is data (`-d "a=1; import
			// urllib.request"`), unless a PowerShell backtick escapes it.
			if c == quote {
				quote = 0
			} else if c == '`' && i+1 < len(s) {
				i++
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			continue
		}
		switch c {
		case '&':
			if i > 0 && s[i-1] == '>' {
				continue // 2>&1, >&2 — part of a redirection
			}
			if i+1 < len(s) && s[i+1] == '&' {
				flush(i)
				i++
				start = i + 1
				continue
			}
			if i+1 < len(s) && s[i+1] == '>' {
				continue // &>file
			}
			flush(i)
			start = i + 1
		case ';', '\n':
			flush(i)
			start = i + 1
		case '|':
			if i+1 < len(s) && s[i+1] == '|' {
				flush(i)
				i++
				start = i + 1
				continue
			}
			flush(i)
			start = i + 1
		case '\\':
			if i+1 < len(s) && s[i+1] == '(' {
				flush(i)
				i++
				start = i + 1
			}
		}
	}
	flush(len(s))
	return out
}

// unwrapScriptBlock turns `{cmd…}` (cmd/PowerShell script block) into `cmd…`;
// the remnant is still scanned for its own separators.
func unwrapScriptBlock(seg string) []string {
	t := strings.TrimSpace(seg)
	if !strings.HasPrefix(t, "{") {
		return []string{seg}
	}
	inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(strings.TrimPrefix(t, "{")), "}"))
	if inner == "" {
		return nil
	}
	return []string{inner}
}

// inlineSubstitutions replaces every command substitution with its recursively
// normalized body, keeping the surrounding text (a bare URL next to a
// substitution is still a destination).
func inlineSubstitutions(seg, scopeRoot string, depth, budget int) (string, []string) {
	var unknown []string
	var b strings.Builder
	for i := 0; i < len(seg); {
		c := seg[i]
		if c == '$' && i+1 < len(seg) && seg[i+1] == '(' {
			end := matchParen(seg, i+1)
			if end < 0 {
				return seg, append(unknown, unknownSubst)
			}
			inner, unk := recursion(seg[i+2:end], scopeRoot, depth, budget)
			unknown = append(unknown, unk...)
			// The substitution runs first and produces one word; keeping it a
			// separate segment is what stops a local-only verb in front of it
			// from making the inner destination invisible.
			b.WriteString("; " + inner + "; ")
			i = end + 1
			continue
		}
		if c == '`' {
			// PowerShell's `n, `t, `" and friends are character escapes, not a
			// command substitution (`-join "`n"`), so a closing backtick is not
			// required for them.
			if i+1 < len(seg) && isPowerShellEscape(seg[i+1]) {
				b.WriteString(seg[i : i+2])
				i += 2
				continue
			}
			off := strings.IndexByte(seg[i+1:], '`')
			if off < 0 {
				return seg, append(unknown, unknownSubst)
			}
			inner, unk := recursion(seg[i+1:i+1+off], scopeRoot, depth, budget)
			unknown = append(unknown, unk...)
			b.WriteString("; " + inner + "; ")
			i += off + 2
			continue
		}
		b.WriteByte(c)
		i++
	}
	return b.String(), unknown
}

// isPowerShellEscape reports a character that a leading backtick only escapes in
// PowerShell (“ `n “), never a command substitution.
func isPowerShellEscape(c byte) bool {
	switch c {
	case 'n', 't', 'r', '0', 'a', 'b', 'e', 'f', 'v', '"', '\'', '\\', '$', '`':
		return true
	}
	return false
}

// recursion parses one substitution/wrapper body, refusing past the budget.
func recursion(body, scopeRoot string, depth, budget int) (string, []string) {
	if depth > budget {
		return body, []string{unknownSubst}
	}
	sub := scopeNormalizeDepth(body, scopeRoot, depth+1, budget)
	return sub.text, sub.unknown
}

// matchParen finds the ')' closing the '(' at open, honouring quotes.
func matchParen(s string, open int) int {
	depth := 0
	var quote byte
	for i := open; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
		case '(':
			depth++
		case ')':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

// reDynamicVerb matches a segment whose command word is only known at run time.
var reDynamicVerb = regexp.MustCompile("(?im)^[\\s(]*&?(eval|exec|source|invoke-expression|iex)\\s")

// detectDynamicCommand reports whether any segment runs a command whose text is
// resolved at run time (eval/exec/source/Invoke-Expression): the scan cannot
// know what they will reach, so they are unknown, not "empty".
func detectDynamicCommand(segs []string) bool {
	for _, seg := range segs {
		if reDynamicVerb.MatchString(seg) {
			return true
		}
	}
	return false
}

var reParamExpansion = regexp.MustCompile(`\$\{[^}]{0,200}\}`)

// detectShellExpansions flags the expansions that can carry a command or a
// computed word: ${!x}, ${x#pattern}, ${x:-$(…)}, ${x@P}, ${x,,}, plus the
// Windows %COMSPEC% trampoline. Plain ${HOME} is an ordinary word and is let
// through.
func detectShellExpansions(s string) []string {
	var unknown []string
	lower := strings.ToLower(s)
	if strings.Contains(lower, "%comspec%") {
		unknown = append(unknown, unknownDyn)
	}
	for _, m := range reParamExpansion.FindAllString(s, -1) {
		inner := strings.TrimSuffix(strings.TrimPrefix(m, "${"), "}")
		if strings.ContainsAny(inner, "#^,") || strings.Contains(inner, "$(") ||
			strings.Contains(inner, "`") || strings.Contains(inner, "@") ||
			strings.HasPrefix(inner, "!") {
			unknown = append(unknown, unknownExpansion)
			continue
		}
		// ${x:-/bin/sh} — a default that looks like a path is a verb in disguise.
		if i := strings.IndexAny(inner, ":-="); i >= 0 {
			if def := strings.TrimSpace(inner[i+1:]); strings.HasPrefix(def, "/") || strings.HasPrefix(def, ".") {
				unknown = append(unknown, unknownExpansion)
			}
		}
	}
	return unknown
}

// decodePowerShellEncoded decodes a -EncodedCommand payload: PowerShell writes
// base64 of UTF-16LE, but tool-generated command lines often carry UTF-8.
func decodePowerShellEncoded(s string) (string, bool) {
	fields := strings.Fields(s)
	if len(fields) == 0 {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Trim(fields[0], `"'`))
	if err != nil {
		if raw, err = base64.RawStdEncoding.DecodeString(strings.Trim(fields[0], `"'"`)); err != nil {
			return "", false
		}
	}
	if len(raw) >= 4 && len(raw)%2 == 0 {
		u := make([]uint16, len(raw)/2)
		ok := true
		for i := 0; i < len(u); i++ {
			u[i] = uint16(raw[2*i]) | uint16(raw[2*i+1])<<8
			if u[i] > 0x7e || (u[i] < 0x20 && u[i] != '\n' && u[i] != '\t') {
				ok = false
				break
			}
		}
		if ok {
			return string(utf16.Decode(u)), true
		}
	}
	if utf8.Valid(raw) {
		return string(raw), true
	}
	return "", false
}
