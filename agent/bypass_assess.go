package agent

import (
	"sort"
	"strings"
)

// BypassStatusCount is one blocking status and how many recorded requests
// received it on a path.
type BypassStatusCount struct {
	Status int `json:"status"`
	Count  int `json:"count"`
}

// BypassPath is the failure-map row for one blocked path: the path's statuses,
// the ladder rungs actually evidenced, the rungs still untried and the final
// verdict. It is what the ledger's C1 surface (failure map) renders.
type BypassPath struct {
	Path     string              `json:"path"`
	Statuses []BypassStatusCount `json:"statuses"`
	// Steps is filled for every blocked path. Missing/Remaining/Exhausted are
	// meaningful only while the ladder is still open; a path whose ladder closed
	// keeps Steps as the evidence and an empty Remaining.
	Steps        []string `json:"steps_done"`
	StepsMissing []string `json:"steps_missing"`
	// Remaining are the concrete forms the record proves were never sent yet —
	// the "what is left" column. Empty when the direction is closed.
	Remaining []string `json:"remaining"`
	Variants  int      `json:"bypass_variants"`
	Budget    int      `json:"variant_budget"`
	Exhausted bool     `json:"budget_exhausted"`
	// Closed is true once no further bypass work is owed: the required rungs
	// were tried or the variant budget is spent.
	Closed bool `json:"closed"`
}

// BypassFailureMap is the whole-task verdict: every blocked path, the open ones
// first (same order bypass_debt reports), then the closed evidence.
type BypassFailureMap struct {
	Paths []BypassPath `json:"paths"`
}

// BypassFailureMap reads the task's recorded traffic and builds the per-path
// failure map (blocked statuses, tried rungs, remaining concrete steps). It runs
// the exact same gate logic as bypass_debt — nothing here re-judges a record.
// verified=false means the record could not be read (capture off / lookup
// failed); ok=false means the resolver is not wired (capture not configured).
func (t *ToolSet) BypassFailureMap() (fm BypassFailureMap, verified, ok bool, note string) {
	if t.bypassResolve == nil || t.taskID <= 0 {
		return BypassFailureMap{Paths: []BypassPath{}}, false, false, errBypassUnverifiable.Error()
	}
	recorded, err := t.bypassResolve(t.taskID)
	if err != nil {
		return BypassFailureMap{Paths: []BypassPath{}}, false, true, err.Error()
	}
	outcomes := make([]bypassOutcome, 0, len(recorded))
	for _, r := range recorded {
		rec, ok := parseBypassRecord(r.Raw)
		if !ok {
			continue
		}
		outcomes = append(outcomes, bypassOutcome{bypassRecord: rec, Status: r.Status})
	}
	return BuildBypassFailureMap(outcomes), true, true, ""
}

// BuildBypassFailureMapFromRaws is the text-level entry point: it parses each
// raw request exactly as bypass_debt does (an unreadable row is skipped, never
// counted as "no record") and builds the map.
func BuildBypassFailureMapFromRaws(recorded []BypassOutcome) BypassFailureMap {
	outcomes := make([]bypassOutcome, 0, len(recorded))
	for _, r := range recorded {
		rec, ok := parseBypassRecord(r.Raw)
		if !ok {
			continue
		}
		outcomes = append(outcomes, bypassOutcome{bypassRecord: rec, Status: r.Status})
	}
	return BuildBypassFailureMap(outcomes)
}

// BuildBypassFailureMap folds the outcomes through the gate's own variant-set
// note() (so "tried" means exactly what bypass_debt means by it) and adds the
// remaining-step forms and the per-status counts. A zero-status outcome (the
// pre-request snapshot http_probe keeps) still counts as a sent form, so
// remaining steps never accuse a sent request of being untried.
func BuildBypassFailureMap(outcomes []bypassOutcome) BypassFailureMap {
	groups := map[string]*bypassVariantSet{}
	var order []string
	statusCounts := map[string]map[int]int{}
	forms := map[string][]bypassRecord{}
	for _, o := range outcomes {
		path, ok := requestPath(o.Path)
		if !ok {
			continue
		}
		key := bypassCanonicalPath(path)
		o.Group = key
		v := groups[key]
		if v == nil {
			v = newBypassVariantSet()
			groups[key] = v
			order = append(order, key)
		}
		v.note(o.bypassRecord, o.Status)
		if o.Status == 403 || o.Status == 404 {
			if statusCounts[key] == nil {
				statusCounts[key] = map[int]int{}
			}
			statusCounts[key][o.Status]++
		}
		forms[key] = append(forms[key], o.bypassRecord)
	}
	type row struct {
		path BypassPath
		open bool
	}
	rows := make([]row, 0, len(order))
	for _, key := range order {
		v := groups[key]
		if len(v.blocked) == 0 {
			continue
		}
		d, open := v.debt(key)
		p := BypassPath{
			Path:         key,
			Steps:        append([]string{}, d.Steps...),
			StepsMissing: append([]string{}, d.Missing...),
			Remaining:    []string{},
			Variants:     d.Variants,
			Budget:       d.Budget,
			Exhausted:    d.Exhausted,
			Closed:       !open,
		}
		for status, n := range statusCounts[key] {
			p.Statuses = append(p.Statuses, BypassStatusCount{Status: status, Count: n})
		}
		sort.Slice(p.Statuses, func(a, b int) bool { return p.Statuses[a].Status < p.Statuses[b].Status })
		if open {
			p.Remaining = remainingBypassForms(key, forms[key], d.Missing)
		}
		rows = append(rows, row{path: p, open: open})
	}
	// Same order bypass_debt reports: open paths first, path-ascending inside
	// each group. Traffic read order must not decide it (reads are newest-first).
	sort.SliceStable(rows, func(i, j int) bool {
		if rows[i].open != rows[j].open {
			return rows[i].open
		}
		return rows[i].path.Path < rows[j].path.Path
	})
	out := BypassFailureMap{Paths: make([]BypassPath, 0, len(rows))}
	for _, r := range rows {
		out.Paths = append(out.Paths, r.path)
	}
	return out
}

// remainingBypassForms names the untried forms on one blocked path: for each
// missing rung, the concrete requests of that rung the record shows were never
// sent. Method is answered from what was sent (every unsent method); the marker
// headers and path variants are listed when never sent; content-type/encoding
// cannot be enumerated from a record, so the rung's concrete form is named.
func remainingBypassForms(key string, sent []bypassRecord, missing []string) []string {
	out := []string{}
	for _, step := range missing {
		switch bypassStep(step) {
		case stepMethod:
			used := map[string]bool{}
			for _, r := range sent {
				used[r.Method] = true
			}
			var left []string
			for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
				if !used[m] {
					left = append(left, m)
				}
			}
			if len(left) > 0 {
				out = append(out, "method: "+strings.Join(left, ","))
			}
		case stepHeader:
			var left []string
			for _, m := range bypassHeaderMarkers {
				hit := false
				for _, r := range sent {
					if v, ok := r.Headers[m]; ok && v != "" && !strings.EqualFold(v, "false") {
						hit = true
						break
					}
				}
				if !hit {
					left = append(left, m)
				}
			}
			if len(left) > 0 {
				out = append(out, "header: "+strings.Join(left, ","))
			}
		case stepPath:
			// Mirror addPathVariant: the baseline "key", its "$key/" form and any
			// form bypassCanonicalPath folds to key (case, trailing "/", ";",
			// dot segments) are evidencing forms. Only forms never sent are left.
			slashSent, caseSent := false, false
			for _, r := range sent {
				switch {
				case r.Path == key+"/" || r.Path == strings.ToUpper(key)+"/":
					slashSent = true
					caseSent = true
				case bypassCanonicalPath(r.Path) == key:
					if r.Path != key {
						caseSent = true
					}
				}
			}
			// "/admin/" covers the trailing-slash form; whether key itself was
			// sent says nothing extra (it is the baseline, always sent to block).
			if !caseSent {
				out = append(out, "path: 대소문자 변형 "+strings.ToUpper(key))
			}
			if key != "/" && !slashSent {
				out = append(out, "path: 후행 슬래시 "+key+"/")
			}
		case stepContentType:
			out = append(out, "content_type: JSON 대신 form/multipart 로 재전송")
		case stepEncoding:
			out = append(out, "encoding: 이중 인코딩(%2f/%252f)·%uXXXX·후행 ; 파라미터")
		}
	}
	return out
}
