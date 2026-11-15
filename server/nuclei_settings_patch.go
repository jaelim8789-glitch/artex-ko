package server

import (
	"net/http"

	"github.com/Autumn-27/artex/agent"
)

// settingsNucleiOverlay is the nuclei_* slice of settings that the settings page
// reads and writes. It is merged into the existing GET/PUT /api/settings so the
// page keeps one request path and no extra route is needed.
type settingsNucleiOverlay struct {
	Enabled        *bool   `json:"nuclei_enabled,omitempty"`
	Binary         *string `json:"nuclei_binary,omitempty"`
	Templates      *string `json:"nuclei_templates,omitempty"`
	TimeoutSeconds *int    `json:"nuclei_timeout_seconds,omitempty"`
	RateLimit      *int    `json:"nuclei_rate_limit,omitempty"`
	Severity       *string `json:"nuclei_severity,omitempty"`
	MaxTargets     *int    `json:"nuclei_max_targets,omitempty"`
}

// applyNucleiOverlay persists whichever nuclei fields the caller sent (nil =
// leave untouched) and drops cached per-task bundles so the tool list is rebuilt.
func (s *Server) applyNucleiOverlay(o settingsNucleiOverlay) bool {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return false
	}
	pg := s.m.PG()
	changed := false
	set := func(key, val string) {
		_ = pg.SetSetting(key, val)
		changed = true
	}
	if o.Enabled != nil {
		set(settingNucleiEnabled, boolStr(*o.Enabled))
	}
	if o.Binary != nil {
		set(settingNucleiBinary, trimSpace(*o.Binary))
	}
	if o.Templates != nil {
		set(settingNucleiTemplates, trimSpace(*o.Templates))
	}
	if o.TimeoutSeconds != nil {
		set(settingNucleiTimeoutSec, intStr(*o.TimeoutSeconds))
	}
	if o.RateLimit != nil {
		set(settingNucleiRateLimit, intStr(*o.RateLimit))
	}
	if o.Severity != nil {
		set(settingNucleiSeverity, trimSpace(*o.Severity))
	}
	if o.MaxTargets != nil {
		set(settingNucleiMaxTargets, intStr(*o.MaxTargets))
	}
	if changed {
		s.invalidateTaskAgents()
	}
	return changed
}

// nucleiOverlayForView builds the read half of the overlay for GET /api/settings.
func (s *Server) nucleiOverlayForView() map[string]any {
	if s == nil || s.m == nil || s.m.PG() == nil {
		return nil
	}
	pg := s.m.PG()
	get := func(key string) string {
		v, _, _ := pg.GetSetting(key)
		return trimSpace(v)
	}
	timeoutSec := atoiOr(get(settingNucleiTimeoutSec), defaultNucleiTimeoutSec)
	maxTargets := atoiOr(get(settingNucleiMaxTargets), defaultNucleiMaxTargets)
	return map[string]any{
		"nuclei_enabled":         pg.GetBool(settingNucleiEnabled, false),
		"nuclei_binary":          get(settingNucleiBinary),
		"nuclei_templates":       get(settingNucleiTemplates),
		"nuclei_timeout_seconds": timeoutSec,
		"nuclei_rate_limit":      atoiOr(get(settingNucleiRateLimit), 0),
		"nuclei_severity":        get(settingNucleiSeverity),
		"nuclei_max_targets":     maxTargets,
		"nuclei_resolved_binary": (&agent.NucleiOpts{Enabled: true, Binary: get(settingNucleiBinary)}).ResolveBinary(),
	}
}

func (s *Server) pgGetSettingsNuclei(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	writeJSON(w, 200, s.nucleiOverlayForView())
}
