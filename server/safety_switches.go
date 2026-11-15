package server

// Global safety switches for external tool execution.
//
//	global_scan_halt      bool, default false — platform-wide emergency stop.
//	                      Read per tool call, so flipping it halts every running
//	                      worker on its next Bash / nuclei_scan / port_scan /
//	                      http_probe call (scope check bypassed on purpose: a
//	                      halt is stricter than a scope decision).
//	tool_rate_limit_per_min int, default 0 = unlimited — process-wide token
//	                      bucket shared by nuclei_scan/port_scan/http_probe.
const (
	settingGlobalScanHalt  = "global_scan_halt"
	settingToolRateLimit   = "tool_rate_limit_per_min"
	maxToolRateLimitPerMin = 3600
)

// globalScanHalt reports the halt switch (default off).
func (s *Server) globalScanHalt() bool {
	if s.m.pg == nil {
		return false
	}
	return s.m.pg.GetBool(settingGlobalScanHalt, false)
}

// toolRateLimitPerMin reports the external-tool rate limit (0 = unlimited).
// Out-of-range or unparsable values fall back to "unlimited" rather than
// silently throttling to a wrong number.
func (s *Server) toolRateLimitPerMin() int {
	if s.m.pg == nil {
		return 0
	}
	v, ok, _ := s.m.pg.GetSetting(settingToolRateLimit)
	if !ok {
		return 0
	}
	n := atoiOr(v, 0)
	if n < 0 || n > maxToolRateLimitPerMin {
		return 0
	}
	return n
}
