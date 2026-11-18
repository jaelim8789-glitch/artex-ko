package server

import (
	"log"
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// task budget settings (settings KV). These are the platform defaults for new
// tasks: a deadline and an idle window. 0 means unlimited/off, but it is only
// honoured when the operator also flips the allow-zero switch — otherwise a
// task created without explicit values would still run until the wallet empties.
const (
	settingTaskTimeoutSeconds     = "task_default_timeout_seconds"
	settingTaskNoResultSeconds    = "task_default_no_result_seconds"
	settingTaskNoResultMinFinding = "task_default_no_result_min_findings"
	settingTaskAllowUnbounded     = "task_allow_unbounded"
	settingTaskMaxInputTokens     = "task_default_max_input_tokens"
)

// applyTaskBudgetDefaults loads the operator's budget defaults into the db
// package. Called at startup and whenever the settings are saved.
func (s *Server) applyTaskBudgetDefaults() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	timeout := db.DefaultTaskTimeoutSeconds
	if v, _, _ := s.m.pg.GetSetting(settingTaskTimeoutSeconds); strings.TrimSpace(v) != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			timeout = n
		}
	}
	noResult := db.DefaultNoResultSeconds
	if v, _, _ := s.m.pg.GetSetting(settingTaskNoResultSeconds); strings.TrimSpace(v) != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
			noResult = n
		}
	}
	minFind := db.DefaultNoResultMinFindings
	if v, _, _ := s.m.pg.GetSetting(settingTaskNoResultMinFinding); strings.TrimSpace(v) != "" {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			minFind = n
		}
	}
	allowZero := s.m.pg.GetBool(settingTaskAllowUnbounded, false)
	db.SetGlobalTaskBudget(timeout, noResult, minFind, allowZero)
	maxTokens := db.DefaultMaxInputTokens
	if v, _, _ := s.m.pg.GetSetting(settingTaskMaxInputTokens); strings.TrimSpace(v) != "" {
		if n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && n >= 0 {
			maxTokens = n
		}
	}
	db.SetGlobalMaxInputTokens(maxTokens)
	log.Printf("[budget] 태스크 기본 예산: timeout=%ds no_result=%ds min_findings=%d allow_unbounded=%v max_input_tokens=%d",
		timeout, noResult, minFind, allowZero, maxTokens)
}
