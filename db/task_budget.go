package db

import (
	"log"
	"regexp"
	"strings"
	"sync"
)

// Budget guardrails. A task with no deadline and no idle checkpoint runs until
// its goals are judged met — in practice that is "until the API balance is gone"
// (measured: 44M input tokens over ~1.5h on two benchmark tasks). These defaults
// bound that without changing how a normal task behaves: when the caller sets a
// value, it wins; when it leaves 0, the platform default applies instead of
// "unlimited".
const (
	DefaultTaskTimeoutSeconds  = 1800 // 30min: 실측상 성과의 대부분이 앞 10분에 나온다
	DefaultNoResultSeconds     = 600  // 10min 무성과 = 그 방향은 사실상 막힘
	DefaultNoResultMinFindings = 1
	taskBudgetOverrideSetting  = "task_budget_override_allow"
	taskBudgetEnvPrefix        = "ARTEX_TASK_"
)

var globalTaskBudget = struct {
	mu        sync.RWMutex
	timeout   int
	noResult  int
	minFind   int
	allowZero bool
}{timeout: DefaultTaskTimeoutSeconds, noResult: DefaultNoResultSeconds, minFind: DefaultNoResultMinFindings}

// SetGlobalTaskBudget overrides the platform defaults from settings/startup.
// timeout/noResult of 0 mean "unlimited/off" but are only honoured when
// allowZero is also set — an operator must opt in explicitly to unbounded runs.
func SetGlobalTaskBudget(timeout, noResult, minFind int, allowZero bool) {
	globalTaskBudget.mu.Lock()
	defer globalTaskBudget.mu.Unlock()
	if timeout < 0 {
		timeout = 0
	}
	if noResult < 0 {
		noResult = 0
	}
	if minFind < 1 {
		minFind = 1
	}
	globalTaskBudget.timeout, globalTaskBudget.noResult, globalTaskBudget.minFind, globalTaskBudget.allowZero = timeout, noResult, minFind, allowZero
}

// GlobalTaskBudget reports the effective defaults.
func GlobalTaskBudget() (timeout, noResult, minFind int, allowZero bool) {
	globalTaskBudget.mu.RLock()
	defer globalTaskBudget.mu.RUnlock()
	return globalTaskBudget.timeout, globalTaskBudget.noResult, globalTaskBudget.minFind, globalTaskBudget.allowZero
}

// applyBudgetDefaults fills the caller's zero values with the platform defaults
// so no task can be created with both clocks off unless explicitly allowed.
func applyBudgetDefaults(opts *TaskCreateOptions) {
	timeout, noResult, minFind, allowZero := GlobalTaskBudget()
	if opts.TimeoutSeconds <= 0 && !allowZero {
		opts.TimeoutSeconds = timeout
	}
	if opts.NoResultSeconds <= 0 && !allowZero {
		opts.NoResultSeconds = noResult
		if opts.NoResultMinFindings <= 0 {
			opts.NoResultMinFindings = minFind
		}
	}
	applyTokenBudgetDefaults(opts)
}

// quotaExhaustedMarkers are provider phrases that mean "the account cannot pay
// for another call" — distinct from a rate limit, which recovers by waiting.
var quotaExhaustedMarkers = []string{
	"insufficient balance", "insufficient_quota", "credit balance is too low",
	"exceeded your current quota", "billing hard limit", "billing_not_active",
	"status 402", "payment required",
}

var insufficientBalanceRe = regexp.MustCompile(`(?i)insufficient[_ ]?balance|余额不足|额度不足|欠费`)

// LooksLikeQuotaExhausted is the db-side copy of the provider signal, used by
// the engine to stop a task instead of retrying into an empty wallet.
func LooksLikeQuotaExhausted(msg string) bool {
	m := strings.ToLower(msg)
	for _, marker := range quotaExhaustedMarkers {
		if strings.Contains(m, marker) {
			return true
		}
	}
	return insufficientBalanceRe.MatchString(msg)
}

// StopReasonQuotaExhausted marks a task stopped because the provider rejected a
// call for lack of balance/quota.
const StopReasonQuotaExhausted = "quota_exhausted"

// StopTaskForQuotaExhausted records the stop reason once. Returns true when this
// call is the one that transitioned the task (so the engine cancels only once).
func (d *DB) StopTaskForQuotaExhausted(taskID int64, detail string) (bool, error) {
	if len(detail) > 500 {
		detail = detail[:500]
	}
	var id int64
	err := d.QueryRow(`UPDATE tasks SET stop_reason=$2
 WHERE id=$1 AND (stop_reason='' OR stop_reason<>$2)
 RETURNING id`, taskID, StopReasonQuotaExhausted).Scan(&id)
	if err != nil {
		if err.Error() == "sql: no rows in result set" {
			return false, nil
		}
		return false, err
	}
	log.Printf("[budget] task %d: 잔액/쿼터 소진으로 중단(%s)", taskID, detail)
	return true, nil
}
