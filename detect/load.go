// Package detect turns this fork's detections/ corpus — the Sigma rules, the
// Suricata rules and the indicator list — into an in-memory rule set, and matches
// recorded HTTP exchanges against it. Matching is purely local: no network call,
// no external rule tool. It answers one question for an autonomous scan: "would
// the target's own detectors have noticed what we just sent?"
package detect

import (
	"encoding/csv"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"
)

// Rules is the parsed corpus. Only the rule kinds that can be evaluated against
// a recorded HTTP request are kept:
//
//   - Sigma http/proxy rules with a User-Agent field, and keyword rules (matched
//     against the raw request line + heads + body head);
//   - Suricata rules whose content matches are scoped to an http.* buffer.
//
// Host/file/process rules (recording-proxy CA, destructive shell hunting) and
// every correlation rule are deliberately skipped: they describe host artifacts
// or event counts, not one request, so matching them here would be make-believe.
type Rules struct {
	Rules  []Rule
	Iocs   []IoC
	Warned []string // parse problems; rules behind them were skipped
}

// Rule is one matchable detection. Refs come from load-time resolution (an
// indicator row that names the Sigma rule that mirrors it).
type Rule struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Source   string   `json:"source"` // "sigma" | "suricata"
	Severity string   `json:"severity,omitempty"`
	Methods  []string `json:"methods,omitempty"`
	Fields   []Field  `json:"fields,omitempty"` // empty = plain substring anywhere
	Refs     []string `json:"refs,omitempty"`
}

// Field is one case-insensitive match over a request part. All fields of a rule
// must match (Sigma's single-selection AND).
type Field struct {
	Part   string   // "user-agent" | "header:<name>" | "url" | "body" | "method" | "any"
	Values []string // any of these satisfies the field
}

// IoC is one indicator row that is a literal value seen on the wire.
type IoC struct {
	ID          string `json:"id"`
	Type        string `json:"type"`
	Value       string `json:"value"`
	Perspective string `json:"perspective"`
}

// iocTypes are the indicator types that can appear in an HTTP request as a
// literal string. Host/port/schema indicators are host-triage leads (check with
// ss/psql), not request contents.
var iocTypes = map[string]bool{"http.user-agent": true, "string": true}

// maxCorpusFileBytes caps one corpus file (Sigma rule, Suricata rules, indicator
// CSV). A real rule is a few KiB; anything past 2 MiB is a misplaced or hostile
// file and is skipped instead of being read into memory.
const maxCorpusFileBytes = 2 << 20

// Load parses dir (the detections/ tree). An unreadable corpus yields an empty
// Rules rather than an error: the caller treats "nothing loaded" as "no rules",
// and Warned records why. Parse failures skip the single file/rule.
func Load(dir string) *Rules {
	r := &Rules{}
	readFile := func(rel string) ([]byte, bool) {
		p := filepath.Join(dir, filepath.FromSlash(rel))
		fi, err := os.Stat(p)
		if err != nil {
			r.warnf("%s: %v", rel, err)
			return nil, false
		}
		if fi.Size() > maxCorpusFileBytes {
			r.warnf("%s: %d bytes, 파일 상한(%d) 초과로 건너뜀", rel, fi.Size(), maxCorpusFileBytes)
			return nil, false
		}
		f, err := os.Open(p)
		if err != nil {
			r.warnf("%s: %v", rel, err)
			return nil, false
		}
		defer f.Close()
		// Stat 과 Open 사이에 파일이 커질 수 있으므로 읽기 자체도 상한을 건다(+1 로 초과 감지).
		b, err := io.ReadAll(io.LimitReader(f, maxCorpusFileBytes+1))
		if err != nil {
			r.warnf("%s: %v", rel, err)
			return nil, false
		}
		if len(b) > maxCorpusFileBytes {
			r.warnf("%s: 파일 상한(%d) 초과로 건너뜀", rel, maxCorpusFileBytes)
			return nil, false
		}
		return b, true
	}
	// Indicators load last: their `rule` column resolves which Sigma rule mirrors
	// them, so the Sigma files must already be registered.
	sigma := map[string]string{} // sigma file base name → its User-Agent value
	r.loadSigmaDir(dir, "sigma", readFile, sigma)
	if b, ok := readFile("suricata/artex.rules"); ok {
		r.loadSuricata("suricata/artex.rules", b)
	}
	if b, ok := readFile("indicators/artex_indicators.csv"); ok {
		r.loadIndicators("indicators/artex_indicators.csv", b, sigma)
	}
	return r
}

func (r *Rules) warnf(format string, args ...any) {
	r.Warned = append(r.Warned, fmt.Sprintf(format, args...))
}

// --- Sigma ---

func (r *Rules) loadSigmaDir(dir, rel string, readFile func(string) ([]byte, bool), prompts map[string]string) {
	entries, err := os.ReadDir(filepath.Join(dir, filepath.FromSlash(rel)))
	if err != nil {
		r.warnf("%s: %v", rel, err)
		return
	}
	for _, e := range entries {
		name := rel + "/" + e.Name()
		if e.IsDir() {
			// Only the rule trees are read; README dirs holding no yml are harmless.
			r.loadSigmaDir(dir, name, readFile, prompts)
			continue
		}
		if !strings.EqualFold(filepath.Ext(e.Name()), ".yml") && !strings.EqualFold(filepath.Ext(e.Name()), ".yaml") {
			continue
		}
		b, read := readFile(name)
		if !read {
			continue
		}
		rule, promptField, ok := parseSigma(name, b, r)
		if ok && promptField != "" {
			prompts[filepath.Base(name)] = promptField
		}
		if ok && rule != nil {
			r.Rules = append(r.Rules, *rule)
		}
	}
}

// parseSigma reads one rule. promptField returns the raw detection value when
// the rule keys on a User-Agent (the indicator list mirrors those). ok=false
// means the rule was skipped (reported in Warned only when it was broken, not
// when it is simply not request-matchable).
func parseSigma(rel string, b []byte, r *Rules) (rule *Rule, promptField string, ok bool) {
	var doc struct {
		Title     string         `yaml:"title"`
		ID        string         `yaml:"id"`
		Level     string         `yaml:"level"`
		Detection map[string]any `yaml:"detection"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		r.warnf("%s: yaml: %v", rel, err)
		return nil, "", false
	}
	d := doc.Detection
	if d == nil {
		return nil, "", false // correlation/host rule: not a single-request match
	}
	out := &Rule{ID: doc.ID, Title: doc.Title, Source: "sigma", Severity: strings.ToLower(doc.Level)}
	if out.ID == "" {
		out.ID = strings.TrimSuffix(filepath.Base(rel), filepath.Ext(rel))
	}
	uaValues := uaFieldValues(d)
	if len(uaValues) > 0 {
		promptField = uaValues[0]
	}
	// Keywords: the rule matches a literal anywhere in the event.
	if kw, ok := d["keywords"]; ok {
		vals := stringList(kw)
		if len(vals) == 0 {
			r.warnf("%s: keywords is empty", rel)
			return nil, promptField, false
		}
		out.Fields = []Field{{Part: "any", Values: vals}}
		return out, promptField, true
	}
	var fields []Field
	condition := strings.TrimSpace(fmt.Sprint(d["condition"]))
	orOfSelections := strings.HasPrefix(condition, "1 of")
	for key, val := range d {
		if key == "condition" || key == "timeframe" {
			continue
		}
		sel, isMap := val.(map[string]any)
		if !isMap {
			r.warnf("%s: detection.%s is not a selection map", rel, key)
			continue
		}
		var part string
		var vals []string
		for fkey, fval := range sel {
			name, _ := splitFieldKey(fkey)
			p, requestScoped := fieldPart(name)
			// Reset both on every field: yaml.Unmarshal reuses the element's
			// previous values, so a stale part from a softer field must not
			// survive a host/file field that disqualifies this selection.
			part, vals = "", nil
			if !requestScoped {
				// Host/file/process field (TargetFilename, CommandLine, host, …):
				// this selection cannot be judged from one recorded request.
				// (A modifier is optional — cs-user-agent / url|contains both
				// denote a request field.)
				break
			}
			part = p
			vals = stringList(fval)
		}
		if part == "" || len(vals) == 0 {
			continue
		}
		if orOfSelections {
			// Sigma's "1 of selection_*" is an OR across selections, which one
			// rule value cannot express — skip the rule instead of requiring
			// every selection (that would invert its meaning).
			r.warnf("%s: condition %q is an OR across selections; skipped", rel, condition)
			return nil, promptField, false
		}
		fields = append(fields, Field{Part: part, Values: vals})
	}
	if len(fields) == 0 {
		return nil, promptField, false
	}
	out.Fields = fields
	out.Methods = methodFilter(d)
	return out, promptField, true
}

// uaFieldValues returns the values of a Sigma User-Agent field, whichever of the
// corpus' two spellings (cs-user-agent in webserver logs, c-useragent on a
// proxy) it uses.
func uaFieldValues(d map[string]any) []string {
	for _, val := range d {
		sel, ok := val.(map[string]any)
		if !ok {
			continue
		}
		for fkey, fval := range sel {
			name, _ := splitFieldKey(fkey)
			if normField(name) == "user-agent" {
				if v := stringList(fval); len(v) > 0 {
					return v
				}
			}
		}
	}
	return nil
}

// methodFilter picks an explicit HTTP-method constraint out of the selections.
func methodFilter(d map[string]any) []string {
	for _, val := range d {
		sel, ok := val.(map[string]any)
		if !ok {
			continue
		}
		for fkey, fval := range sel {
			if name, _ := splitFieldKey(fkey); normField(name) == "method" {
				return stringList(fval)
			}
		}
	}
	return nil
}

func splitFieldKey(k string) (name string, mods []string) {
	parts := strings.Split(k, "|")
	return parts[0], parts[1:]
}

func normField(name string) string {
	s := strings.ToLower(strings.TrimSpace(name))
	s = strings.TrimPrefix(s, "cs-")
	return strings.TrimPrefix(s, "c-")
}

// fieldPart maps a Sigma field name to the request part we can test. The second
// return is false for fields that describe something other than the request
// (file paths, command lines, host names, process data): a rule keyed on those
// is a host-forensic rule, not a target-side one, and must not match an HTTP
// exchange by accident.
func fieldPart(name string) (part string, requestScoped bool) {
	switch normField(name) {
	case "user-agent", "useragent", "ua":
		return "user-agent", true
	case "url", "uri", "request-url", "cs-uri":
		return "url", true
	case "method", "cs-method":
		return "method", true
	case "body", "request-body", "requestbody":
		return "body", true
	case "host", "cs-host":
		return "header:host", true
	case "referer", "cs-referer", "referrer":
		return "header:referer", true
	}
	return "", false
}

func stringList(v any) []string {
	switch t := v.(type) {
	case string:
		if s := strings.TrimSpace(t); s != "" {
			return []string{s}
		}
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	case int, int64, float64:
		return []string{fmt.Sprint(t)}
	}
	return nil
}

// --- Suricata ---

// loadSuricata parses the plain (non-fast-pattern-stripped) rules. A rule is
// kept only when it carries an http.* sticky buffer we can evaluate; its
// content/depth/within semantics are reduced to literal substring matches.
func (r *Rules) loadSuricata(rel string, b []byte) {
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		open := strings.Index(line, "(")
		closeIdx := strings.LastIndex(line, ")")
		if !strings.HasPrefix(line, "alert") || open < 0 || closeIdx <= open {
			r.warnf("%s: unparseable rule: %s", rel, clip(line, 80))
			continue
		}
		body := line[open+1 : closeIdx]
		opts := parseSuricataOpts(body)
		rule := &Rule{Source: "suricata", ID: opts["sid"], Title: unquote(opts["msg"]), Severity: suricataSeverity(opts["classtype"])}
		if rule.ID == "" {
			r.warnf("%s: rule without sid: %s", rel, clip(line, 60))
			continue
		}
		fields, methods, ok := suricataFields(body)
		if !ok {
			continue // no http.* buffer, or detection_filter velocity rule
		}
		rule.Fields = fields
		rule.Methods = methods
		r.Rules = append(r.Rules, *rule)
	}
}

// parseSuricataOpts splits the option list on top-level semicolons only, keeping
// quoted strings (msg/content with ';') intact.
func parseSuricataOpts(body string) map[string]string {
	out := map[string]string{}
	for _, opt := range splitTopLevel(body, ';') {
		k, v, found := strings.Cut(opt, ":")
		if !found {
			continue
		}
		out[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	return out
}

// splitTopLevel splits s on sep, ignoring separators inside double quotes.
func splitTopLevel(s string, sep rune) []string {
	var out []string
	var cur strings.Builder
	inQuote := false
	esc := false
	for _, c := range s {
		switch {
		case esc:
			esc = false
			cur.WriteRune(c)
		case c == '\\':
			esc = true
			cur.WriteRune(c)
		case c == '"':
			inQuote = !inQuote
			cur.WriteRune(c)
		case c == sep && !inQuote:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteRune(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// suricataFields walks the option list, tracking the current http.* sticky
// buffer, and collects content literals per part. A content under http.method is
// an exact method requirement rather than a searchable string. ok=false when the
// rule has no evaluable buffer or needs a cross-request velocity filter.
func suricataFields(body string) (fields []Field, methods []string, ok bool) {
	byPart := map[string][]string{}
	var order []string
	cur := ""
	for _, opt := range splitTopLevel(body, ';') {
		opt = strings.TrimSpace(opt)
		if opt == "" {
			continue
		}
		key, val, hasColon := strings.Cut(opt, ":")
		key, val = strings.TrimSpace(key), strings.TrimSpace(val)
		// Bare option names (http.user_agent, startswith, fast_pattern) carry no
		// colon — the sticky buffer is one of them.
		switch {
		case key == "http.method":
			if hasColon {
				if lit := unquote(val); lit != "" {
					methods = append(methods, strings.ToUpper(lit))
				}
			}
		case strings.HasPrefix(key, "http."):
			cur = bufferPart(key)
			order = append(order, cur)
		case hasColon && key == "content":
			lit := unquote(val)
			if lit == "" {
				continue
			}
			if cur == "" {
				// No sticky buffer: an anywhere-in-request literal.
				cur = "any"
				order = append(order, cur)
			}
			byPart[cur] = append(byPart[cur], lit)
		case !hasColon:
			switch key {
			case "detection_filter", "flowbits", "threshold":
				return nil, nil, false
			}
		}
	}
	if len(byPart) == 0 && len(methods) == 0 {
		return nil, nil, false
	}
	// A method-only rule still needs the UA (or another) literal to be specific;
	// a rule whose only constraint is the method would fire on every request.
	if len(byPart) == 0 {
		return nil, nil, false
	}
	seen := map[string]bool{}
	for _, p := range order {
		if seen[p] || len(byPart[p]) == 0 {
			continue
		}
		seen[p] = true
		fields = append(fields, Field{Part: p, Values: byPart[p]})
	}
	return fields, methods, true
}

// bufferPart maps a Suricata sticky buffer to a request part.
func bufferPart(buf string) string {
	switch buf {
	case "http.user_agent":
		return "user-agent"
	case "http.uri", "http.uri.raw":
		return "url"
	case "http.method":
		// Only reachable for the bare "http.method" buffer, whose content is
		// consumed as a method requirement above.
		return "method"
	case "http.request_body":
		return "body"
	case "http.host":
		return "header:host"
	default:
		// http.header / http.header.raw / http.cookie: matched against the
		// whole header block (the content literal carries the name).
		return "header:any"
	}
}

func suricataSeverity(classtype string) string {
	switch strings.TrimSpace(classtype) {
	case "attempted-admin", "attempted-user", "attempted-recon":
		return "high"
	case "attempted-dos", "misc-attack", "web-application-attack":
		return "medium"
	default:
		return ""
	}
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		s = s[1 : len(s)-1]
	}
	return strings.ReplaceAll(s, `\"`, `"`)
}

// --- Indicators ---

// loadIndicators reads the CSV. A row becomes an IoC only when its value is a
// literal that can appear in a request; every other row (ports, schema names)
// is a host-triage lead and stays out of the matcher.
func (r *Rules) loadIndicators(rel string, b []byte, sigma map[string]string) {
	rd := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(b), "\ufeff")))
	rd.FieldsPerRecord = -1
	rows, err := rd.ReadAll()
	if err != nil {
		r.warnf("%s: csv: %v", rel, err)
		return
	}
	if len(rows) == 0 {
		r.warnf("%s: empty", rel)
		return
	}
	hdr := rows[0]
	col := map[string]int{}
	for i, h := range hdr {
		col[strings.TrimSpace(h)] = i
	}
	need := []string{"id", "type", "value"}
	for _, n := range need {
		if _, ok := col[n]; !ok {
			r.warnf("%s: missing column %q", rel, n)
			return
		}
	}
	get := func(row []string, name string) string {
		i, ok := col[name]
		if !ok || i >= len(row) {
			return ""
		}
		return strings.TrimSpace(row[i])
	}
	for n, row := range rows[1:] {
		typ, val := get(row, "type"), get(row, "value")
		if typ == "" || val == "" {
			r.warnf("%s: row %d has no type/value", rel, n+2)
			continue
		}
		if !iocTypes[typ] {
			continue
		}
		id := get(row, "id")
		ioc := IoC{ID: id, Type: typ, Value: val, Perspective: get(row, "perspective")}
		r.Iocs = append(r.Iocs, ioc)
		// Link the rule that mirrors this indicator (the CSV's `rule` column
		// names the Sigma file) so a hit carries the operator-facing context.
		if sigmaFile := filepath.Base(get(row, "rule")); sigmaFile != "" && sigmaFile != "." {
			promptField := sigma[sigmaFile]
			for i := range r.Rules {
				if promptField != "" && ruleHasValue(&r.Rules[i], promptField) {
					r.Rules[i].Refs = appendUnique(r.Rules[i].Refs, id)
				}
			}
		}
	}
}

func ruleHasValue(rule *Rule, val string) bool {
	for _, f := range rule.Fields {
		for _, v := range f.Values {
			if v == val || strings.HasPrefix(val, v) || strings.HasPrefix(v, val) {
				return true
			}
		}
	}
	return false
}

func appendUnique(list []string, s string) []string {
	for _, e := range list {
		if e == s {
			return list
		}
	}
	return append(list, s)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

// DefaultLimit caps how many exchanges one evaluation reads.
const DefaultLimit = 200

// ClampLimit resolves a caller-supplied limit (0 → DefaultLimit, negatives and
// oversized values capped).
func ClampLimit(n int) int {
	if n <= 0 {
		return DefaultLimit
	}
	if n > 1000 {
		return 1000
	}
	return n
}

// --- cached singleton ---

var (
	cacheMu    sync.Mutex
	cacheDir   string
	cachedRule *Rules
)

// LoadCached returns the corpus parsed from dir, reusing the previous parse for
// the same directory. Tools call this per invocation; a process usually has one
// corpus.
func LoadCached(dir string) *Rules {
	cacheMu.Lock()
	defer cacheMu.Unlock()
	if cachedRule != nil && cacheDir == dir {
		return cachedRule
	}
	cachedRule, cacheDir = Load(dir), dir
	return cachedRule
}

// ResetCache drops the memoized corpus (tests, and a corpus edited at runtime).
func ResetCache() {
	cacheMu.Lock()
	cachedRule, cacheDir = nil, ""
	cacheMu.Unlock()
}
