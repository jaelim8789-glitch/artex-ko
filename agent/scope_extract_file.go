package agent

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// File-content targets: `cat hosts.txt | sniper -target-list /dev/stdin` reaches
// a host that never appears in the command text, so the command-line scan alone
// is blind to it. A segment that reads a LOCAL file with a known reader gets the
// file's contents fed through the same target extraction.
//
// Deliberately narrow: only the readers below, only real files under
// maxScopeFileBytes, and only files OUTSIDE the worker's own working directory —
// the agent writing/reading its own scripts and notes under
// data/tasks/<id>/... must never be blocked (it would stop the agent entirely).

// scopeFileReaders are verbs whose bare arguments are local files they read.
// Not every localOnlyVerb: ls/rm/mkdir/tee/wc/... either write or only list, and
// reading their output as hosts would deny ordinary work.
var scopeFileReaders = map[string]bool{
	"cat": true, "type": true, "get-content": true, "gc": true, "less": true, "more": true,
	"head": true, "tail": true, "grep": true, "egrep": true, "fgrep": true, "rg": true,
	"awk": true, "sed": true,
}

// maxScopeFileBytes caps how much of one file is inspected (64KB).
const maxScopeFileBytes = 64 << 10

// extractFileTargets returns the hosts named inside files this segment reads.
// scopeRoot is the worker's working directory ("" = no exclusion); anything
// inside it is skipped. Unreadable or missing files are silently ignored.
func extractFileTargets(seg, scopeRoot string) []string {
	fields := strings.Fields(stripQuotes(seg))
	if len(fields) < 2 {
		return nil
	}
	verb := strings.ToLower(filepath.Base(strings.Trim(fields[0], `([]{}`)))
	if !scopeFileReaders[verb] {
		return nil
	}
	var out []string
	for _, f := range fileArgs(verb, fields[1:]) {
		if f == "" || insideScopeRoot(f, scopeRoot) {
			continue
		}
		out = append(out, hostsInFile(f)...)
	}
	return out
}

// fileArgs picks the arguments that name a file, skipping flags and the
// pattern operand of grep-family tools (a pattern is never a file).
func fileArgs(verb string, args []string) []string {
	skipNext := false
	patternConsumed := false
	var out []string
	for _, a := range args {
		if skipNext {
			skipNext = false
			continue
		}
		if strings.HasPrefix(a, "-") {
			// -f/-e take a value: for grep -f the value IS a file (handled by the
			// bare-arg path when it looks like one), for the others it's data.
			if a == "-f" || a == "-e" {
				skipNext = true
			}
			continue
		}
		if !patternConsumed && isGrepVerb(verb) {
			// grep PATTERN FILE... — the first bare word is the pattern.
			patternConsumed = true
			continue
		}
		patternConsumed = true
		out = append(out, a)
	}
	return out
}

func isGrepVerb(v string) bool {
	switch v {
	case "grep", "egrep", "fgrep", "rg":
		return true
	}
	return false
}

// insideScopeRoot reports whether p resolves inside root (symlinks resolved so a
// link pointing out of the run dir is still inspected).
func insideScopeRoot(p, root string) bool {
	if root == "" {
		return false
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return false
	}
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	if r, err := filepath.EvalSymlinks(abs); err == nil {
		abs = r
	}
	if r, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = r
	}
	rel, err := filepath.Rel(absRoot, abs)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) && !filepath.IsAbs(rel))
}

// hostsInFile reads at most maxScopeFileBytes of a regular file and extracts
// every host-looking token from its text. Missing/unreadable/oversized-to-open
// files yield nothing: the check must never block on a read failure.
func hostsInFile(p string) []string {
	st, err := os.Stat(p)
	if err != nil || st.IsDir() {
		return nil
	}
	f, err := os.Open(p)
	if err != nil {
		return nil
	}
	defer f.Close()
	buf := make([]byte, maxScopeFileBytes)
	n, err := io.ReadFull(f, buf)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil
	}
	return hostsInText(string(buf[:n]))
}

var (
	reTextDomain = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,24}\b`)
	reTextIPv4   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reTextAuth   = regexp.MustCompile(`\b[A-Za-z0-9._%+-]+@((?:[A-Za-z0-9][A-Za-z0-9.-]*\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}))`)
)

// hostsInText pulls host candidates out of free text: bare IPv4 literals and
// dotted domain names (each line of a target list is usually exactly one host).
// URLs and host:port forms ride on the same regexes the command scan uses.
func hostsInText(text string) []string {
	if text == "" {
		return nil
	}
	var out []string
	for _, m := range reTextDomain.FindAllString(text, -1) {
		out = append(out, m)
	}
	for _, m := range reTextIPv4.FindAllString(text, -1) {
		out = append(out, m)
	}
	for _, m := range reURL.FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	for _, m := range reTextAuth.FindAllStringSubmatch(text, -1) {
		out = append(out, m[1])
	}
	// Host candidates are then normalized + filtered by the same rules the
	// command scan uses, so free text ("README.md", "1.2.3") never becomes a target.
	var kept []string
	for _, c := range dedupeTargets(out) {
		if skipHostToken(c) {
			continue
		}
		if h := normalizeHostToken(c); isHostish(h) {
			kept = append(kept, h)
		}
	}
	return kept
}
