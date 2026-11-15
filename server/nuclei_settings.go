package server

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/db"
)

// nuclei_settings keys (settings KV). The bridge is OFF until an operator turns
// it on: running a scanner against a target is an active test, not a passive
// read, so it must never be enabled implicitly by installing the binary.
const (
	settingNucleiEnabled    = "nuclei_enabled"
	settingNucleiBinary     = "nuclei_binary"
	settingNucleiTemplates  = "nuclei_templates"
	settingNucleiTimeoutSec = "nuclei_timeout_seconds"
	settingNucleiRateLimit  = "nuclei_rate_limit"
	settingNucleiSeverity   = "nuclei_severity"
	settingNucleiMaxTargets = "nuclei_max_targets"
	// Recon bridges, same OFF-by-default rule as nuclei: an active test must be
	// turned on by an operator, never implied by installing a binary.
	settingPortScanEnabled   = "tool_port_scan_enabled"
	settingPortScanBinary    = "tool_port_scan_binary"
	settingPortScanTimeout   = "tool_port_scan_timeout_seconds"
	settingHTTPProbeEnabled  = "tool_http_probe_enabled"
	settingHTTPProbeTimeout  = "tool_http_probe_timeout_seconds"
	settingHTTPProbeInsecure = "tool_http_probe_insecure"
)

const (
	defaultNucleiTimeoutSec = 600
	defaultNucleiMaxTargets = 8
)

// maxSettingsBodyBytes caps the JSON body accepted by the settings PUT handlers.
// Every field is a short scalar, so 1 MiB is generous while keeping a hostile
// client from streaming an unbounded body into the decoder.
const maxSettingsBodyBytes = 1 << 20

// nucleiOpts resolves the nuclei bridge configuration. nil means the tool is
// not offered to any agent. The binary path defaults to PATH/%GOPATH% resolution
// inside agent.NucleiOpts; the template path defaults to the standard
// nuclei-templates install (Windows: %USERPROFILE%\nuclei-templates).
func (s *Server) nucleiOpts() *agent.NucleiOpts {
	pg := s.m.pg
	if pg == nil {
		return nil
	}
	if !pg.GetBool(settingNucleiEnabled, false) {
		return nil
	}
	get := func(key string) string {
		v, _, _ := pg.GetSetting(key)
		return strings.TrimSpace(v)
	}
	timeoutSec := defaultNucleiTimeoutSec
	if n, err := strconv.Atoi(get(settingNucleiTimeoutSec)); err == nil && n > 0 {
		timeoutSec = n
	}
	maxTargets := defaultNucleiMaxTargets
	if n, err := strconv.Atoi(get(settingNucleiMaxTargets)); err == nil && n > 0 {
		maxTargets = n
	}
	rate, _ := strconv.Atoi(get(settingNucleiRateLimit))

	templates := get(settingNucleiTemplates)
	if templates == "" {
		if home, err := os.UserHomeDir(); err == nil {
			def := home + string(os.PathSeparator) + "nuclei-templates"
			if _, err := os.Stat(def); err == nil {
				templates = def
			}
		}
	}
	o := &agent.NucleiOpts{
		Enabled:      true,
		Binary:       get(settingNucleiBinary),
		TemplatesDir: templates,
		Timeout:      time.Duration(timeoutSec) * time.Second,
		MaxTargets:   maxTargets,
		RateLimit:    rate,
	}
	if sev := get(settingNucleiSeverity); sev != "" {
		o.ExtraArgs = append(o.ExtraArgs, "-severity", sev)
	}
	return o
}

// nucleiSettings is the UI/API view of the bridge configuration.
type nucleiSettings struct {
	Enabled        bool   `json:"enabled"`
	Binary         string `json:"binary"`
	Templates      string `json:"templates"`
	TimeoutSeconds int    `json:"timeout_seconds"`
	RateLimit      int    `json:"rate_limit"`
	Severity       string `json:"severity"`
	MaxTargets     int    `json:"max_targets"`
	ResolvedBinary string `json:"resolved_binary"`
}

// pgGetNucleiSettings returns the stored settings plus the binary that would
// actually be executed (so an operator can see a broken PATH before enabling).
func (s *Server) pgGetNucleiSettings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	get := func(key string) string {
		v, _, _ := pg.GetSetting(key)
		return strings.TrimSpace(v)
	}
	timeoutSec, _ := strconv.Atoi(get(settingNucleiTimeoutSec))
	if timeoutSec <= 0 {
		timeoutSec = defaultNucleiTimeoutSec
	}
	maxTargets, _ := strconv.Atoi(get(settingNucleiMaxTargets))
	if maxTargets <= 0 {
		maxTargets = defaultNucleiMaxTargets
	}
	rate, _ := strconv.Atoi(get(settingNucleiRateLimit))
	out := nucleiSettings{
		Enabled: pg.GetBool(settingNucleiEnabled, false), Binary: get(settingNucleiBinary),
		Templates: get(settingNucleiTemplates), TimeoutSeconds: timeoutSec, RateLimit: rate,
		Severity: get(settingNucleiSeverity), MaxTargets: maxTargets,
	}
	probe := agent.NucleiOpts{Enabled: true, Binary: out.Binary}
	out.ResolvedBinary = probe.ResolveBinary()
	// One settings write must invalidate every cached per-task bundle, otherwise
	// an already-built worker keeps the old (disabled) tool list.
	s.invalidateTaskAgents()
	writeJSON(w, 200, out)
}

// pgSaveNucleiSettings persists the bridge configuration and drops cached agent
// bundles so the change takes effect on the next worker run.
func (s *Server) pgSaveNucleiSettings(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxSettingsBodyBytes)
	var body nucleiSettings
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	pairs := [][2]string{
		{settingNucleiEnabled, strconv.FormatBool(body.Enabled)},
		{settingNucleiBinary, strings.TrimSpace(body.Binary)},
		{settingNucleiTemplates, strings.TrimSpace(body.Templates)},
		{settingNucleiTimeoutSec, strconv.Itoa(body.TimeoutSeconds)},
		{settingNucleiRateLimit, strconv.Itoa(body.RateLimit)},
		{settingNucleiSeverity, strings.TrimSpace(body.Severity)},
		{settingNucleiMaxTargets, strconv.Itoa(body.MaxTargets)},
	}
	for _, kv := range pairs {
		if err := pg.SetSetting(kv[0], kv[1]); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	s.invalidateTaskAgents()
	writeJSON(w, 200, map[string]any{"ok": true})
}

// setting accessor used by the manager/resolver path without a *Server.
func nucleiOptsFromPG(pg *db.DB) *agent.NucleiOpts {
	if pg == nil || !pg.GetBool(settingNucleiEnabled, false) {
		return nil
	}
	get := func(key string) string {
		v, _, _ := pg.GetSetting(key)
		return strings.TrimSpace(v)
	}
	timeoutSec := defaultNucleiTimeoutSec
	if n, err := strconv.Atoi(get(settingNucleiTimeoutSec)); err == nil && n > 0 {
		timeoutSec = n
	}
	maxTargets := defaultNucleiMaxTargets
	if n, err := strconv.Atoi(get(settingNucleiMaxTargets)); err == nil && n > 0 {
		maxTargets = n
	}
	rate, _ := strconv.Atoi(get(settingNucleiRateLimit))
	templates := get(settingNucleiTemplates)
	if templates == "" {
		if home, err := os.UserHomeDir(); err == nil {
			def := home + string(os.PathSeparator) + "nuclei-templates"
			if _, err := os.Stat(def); err == nil {
				templates = def
			}
		}
	}
	o := &agent.NucleiOpts{
		Enabled: true, Binary: get(settingNucleiBinary), TemplatesDir: templates,
		Timeout: time.Duration(timeoutSec) * time.Second, MaxTargets: maxTargets, RateLimit: rate,
	}
	if sev := get(settingNucleiSeverity); sev != "" {
		o.ExtraArgs = append(o.ExtraArgs, "-severity", sev)
	}
	return o
}

// portScanOpts resolves the port_scan bridge configuration (nil = off).
func (s *Server) portScanOpts() *agent.PortScanOpts {
	return portScanOptsFromPG(s.m.pg)
}

// httpProbeOpts resolves the http_probe bridge configuration (nil = off).
func (s *Server) httpProbeOpts() *agent.HTTPProbeOpts {
	return httpProbeOptsFromPG(s.m.pg)
}

// portScanOptsFromPG reads the tool_port_scan_* keys. Default timeout 120s.
func portScanOptsFromPG(pg *db.DB) *agent.PortScanOpts {
	if pg == nil || !pg.GetBool(settingPortScanEnabled, false) {
		return nil
	}
	bin, _, _ := pg.GetSetting(settingPortScanBinary)
	timeoutSec := 120
	if v, _, _ := pg.GetSetting(settingPortScanTimeout); strings.TrimSpace(v) != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			timeoutSec = n
		}
	}
	return &agent.PortScanOpts{
		Enabled: true, Binary: strings.TrimSpace(bin),
		Timeout: time.Duration(timeoutSec) * time.Second,
	}
}

// httpProbeOptsFromPG reads the tool_http_probe_* keys. Default timeout 10s.
func httpProbeOptsFromPG(pg *db.DB) *agent.HTTPProbeOpts {
	if pg == nil || !pg.GetBool(settingHTTPProbeEnabled, false) {
		return nil
	}
	insecure, _, _ := pg.GetSetting(settingHTTPProbeInsecure)
	timeoutSec := 10
	if v, _, _ := pg.GetSetting(settingHTTPProbeTimeout); strings.TrimSpace(v) != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n > 0 {
			timeoutSec = n
		}
	}
	return &agent.HTTPProbeOpts{
		Enabled: true, Timeout: time.Duration(timeoutSec) * time.Second,
		Insecure: strings.EqualFold(strings.TrimSpace(insecure), "true"),
	}
}
