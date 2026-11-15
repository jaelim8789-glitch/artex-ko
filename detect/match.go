package detect

import "strings"

// Exchange is the part of one recorded HTTP exchange a rule can see: what the
// worker sent — method, URL and the raw request heads + body prefix. Response
// content is excluded on purpose: detectors on the target side judge the request.
type Exchange struct {
	ID    string
	TS    int64
	URL   string
	Raw   string // raw request: request line, heads, blank line, body (may be truncated)
	Limit int    // body bytes considered (0 → DefaultBodyBytes)
}

// DefaultBodyBytes bounds how much of a request body is searched.
const DefaultBodyBytes = 4096

// Hit is one rule that fired on one exchange.
type Hit struct {
	RuleID    string   `json:"rule_id"`
	Title     string   `json:"title,omitempty"`
	Source    string   `json:"source,omitempty"`
	Severity  string   `json:"severity,omitempty"`
	RuleRefs  []string `json:"indicator_refs,omitempty"`
	MatchedAt string   `json:"matched_at"` // the request part that matched, e.g. "user-agent"
	URL       string   `json:"url"`
	TS        int64    `json:"ts,omitempty"`
	Exchange  string   `json:"exchange_id,omitempty"`
}

// request is an Exchange reduced to the parts rules test.
type request struct {
	method    string
	url       string
	userAgent string
	headers   string // full header block, one "Name: value" per line
	body      string
}

// parseRequest splits the raw request. A body prefix is cut to limit bytes.
func (e Exchange) parse() request {
	limit := e.Limit
	if limit <= 0 {
		limit = DefaultBodyBytes
	}
	raw := e.Raw
	req := request{url: e.URL}
	head := raw
	if i := strings.Index(raw, "\r\n\r\n"); i >= 0 {
		head, req.body = raw[:i], raw[i+4:]
	} else if i := strings.Index(raw, "\n\n"); i >= 0 {
		head, req.body = raw[:i], raw[i+2:]
	}
	if len(req.body) > limit {
		req.body = req.body[:limit]
	}
	lines := strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n")
	if len(lines) > 0 {
		f := strings.Fields(lines[0])
		if len(f) > 0 {
			req.method = strings.ToUpper(f[0])
		}
		if len(f) > 1 && req.url == "" {
			req.url = f[1]
		}
		lines = lines[1:]
	}
	var hb strings.Builder
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		hb.WriteString(ln)
		hb.WriteByte('\n')
		name, val, ok := strings.Cut(ln, ":")
		if ok && normField(name) == "user-agent" {
			req.userAgent = strings.TrimSpace(val)
		}
	}
	req.headers = hb.String()
	return req
}

// Match evaluates every loaded rule against one exchange (refs = the rule set).
func Match(refs *Rules, e Exchange) []Hit {
	if refs == nil {
		return nil
	}
	req := e.parse()
	var hits []Hit
	for i := range refs.Rules {
		rule := &refs.Rules[i]
		if len(rule.Methods) > 0 && !containsFold(rule.Methods, req.method) {
			continue
		}
		if part, ok := matchRule(rule, req); ok {
			hits = append(hits, Hit{
				RuleID: rule.ID, Title: rule.Title, Source: rule.Source, Severity: rule.Severity,
				RuleRefs: rule.Refs, MatchedAt: part, URL: e.URL, TS: e.TS, Exchange: e.ID,
			})
		}
	}
	return hits
}

// matchRule reports the part that satisfied the rule. Every field must match
// (Sigma's single selection is an AND); inside a field any value suffices.
func matchRule(rule *Rule, req request) (string, bool) {
	matchedPartial := false
	var part string
	for _, f := range rule.Fields {
		text := requestPart(req, f.Part)
		if text == "" {
			// A part the request does not carry (no body, no such header) can
			// never satisfy a rule that requires it.
			return "", false
		}
		if !anyContains(text, f.Values) {
			return "", false
		}
		part = f.Part
		// An "any" field can be satisfied by the request line as well; record a
		// more precise part when the URL or UA is what actually matched.
		if f.Part == "any" {
			if a := precisePart(req, f.Values); a != "" {
				part = a
			}
			matchedPartial = true
		}
	}
	if part == "" && matchedPartial {
		part = "any"
	}
	return part, true
}

func requestPart(req request, part string) string {
	switch part {
	case "user-agent":
		return req.userAgent
	case "url":
		return req.url
	case "method":
		return req.method
	case "body":
		return req.body
	case "headers", "header:any":
		return req.headers
	case "any":
		// Everything the request carries, including the request line.
		return req.method + " " + req.url + "\n" + req.headers + req.body
	}
	if name, ok := strings.CutPrefix(part, "header:"); ok && name != "any" {
		for _, ln := range strings.Split(req.headers, "\n") {
			k, v, found := strings.Cut(ln, ":")
			if found && normField(k) == name {
				return v
			}
		}
		return ""
	}
	return ""
}

// precisePart names which part an "any" rule actually matched, for the report.
func precisePart(req request, values []string) string {
	switch {
	case anyContains(req.userAgent, values):
		return "user-agent"
	case anyContains(req.url, values):
		return "url"
	case anyContains(req.body, values):
		return "body"
	case anyContains(req.headers, values):
		return "headers"
	}
	return "any"
}

func anyContains(text string, values []string) bool {
	for _, v := range values {
		if v != "" && strings.Contains(text, v) {
			return true
		}
	}
	return false
}

func containsFold(list []string, s string) bool {
	for _, e := range list {
		if strings.EqualFold(e, s) {
			return true
		}
	}
	return false
}

// IoCHits returns the indicator values that appear literally in an exchange.
func IoCHits(refs *Rules, e Exchange) []IoC {
	if refs == nil || len(refs.Iocs) == 0 {
		return nil
	}
	req := e.parse()
	all := req.method + " " + req.url + "\n" + req.headers + req.body
	var out []IoC
	for _, ioc := range refs.Iocs {
		if strings.Contains(all, ioc.Value) {
			out = append(out, ioc)
		}
	}
	return out
}
