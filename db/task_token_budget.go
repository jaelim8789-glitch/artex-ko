package db

import (
	"context"
	"database/sql"
	"log"
	"strconv"
	"strings"
	"sync"
)

// StopReasonTokenBudget marks a task the engine stopped because it used more
// input tokens than its per-task cap allowed.
//
// Unlike the time/idle guardrails, this one bounds what actually costs money:
// measured on 2026-11-18, a single background task burned 11M input tokens while
// nobody was watching. A cap turns "the balance runs out" into "this task stops".
const StopReasonTokenBudget = "token_budget"

// DefaultMaxInputTokens is the platform default when neither the task nor the
// settings row sets a value. Zero means "no cap" and is only honoured when the
// operator explicitly sets the setting to 0 — the platform never opts itself out.
const DefaultMaxInputTokens int64 = 12_000_000

const settingTaskMaxInputTokens = "task_default_max_input_tokens"

var globalMaxInputTokens = struct {
	mu sync.RWMutex
	v  int64
}{v: DefaultMaxInputTokens}

// SetGlobalMaxInputTokens overrides the platform default cap (0 = disabled).
func SetGlobalMaxInputTokens(v int64) {
	if v < 0 {
		v = 0
	}
	globalMaxInputTokens.mu.Lock()
	globalMaxInputTokens.v = v
	globalMaxInputTokens.mu.Unlock()
}

// GlobalMaxInputTokens reports the effective platform default cap.
func GlobalMaxInputTokens() int64 {
	globalMaxInputTokens.mu.RLock()
	defer globalMaxInputTokens.mu.RUnlock()
	return globalMaxInputTokens.v
}

// applyTokenBudgetDefaults fills a zero task cap with the platform default,
// mirroring applyBudgetDefaults for the time clocks.
func applyTokenBudgetDefaults(opts *TaskCreateOptions) {
	if opts.MaxInputTokens <= 0 {
		opts.MaxInputTokens = GlobalMaxInputTokens()
	}
}

// TaskInputTokens returns the task's total input tokens across every worker and
// planner call recorded in llm_usage. task_id is a text column, so the id is
// passed as a string.
func (d *DB) TaskInputTokens(taskID int64) (int64, error) {
	var n sql.NullInt64
	err := d.QueryRow(
		`SELECT sum(input_tokens) FROM llm_usage WHERE task_id=$1`, strconv.FormatInt(taskID, 10),
	).Scan(&n)
	if err != nil {
		return 0, err
	}
	return n.Int64, nil
}

// CheckTokenBudget records a stop and returns true when the task has exceeded
// its cap. The check is a no-op (true=false) for tasks without a cap.
func (d *DB) CheckTokenBudget(ctx context.Context, taskID int64, used, cap int64) (bool, error) {
	if cap <= 0 || used <= cap {
		return false, nil
	}
	ok, err := d.StopTaskForTokenBudget(taskID, used, cap)
	if err != nil {
		return false, err
	}
	return ok, nil
}

// StopTaskForTokenBudget sets stop_reason once. Returns true only for the call
// that transitioned the task, so the engine cancels exactly once.
func (d *DB) StopTaskForTokenBudget(taskID int64, used, cap int64) (bool, error) {
	var id int64
	err := d.QueryRow(`UPDATE tasks SET stop_reason=$2
 WHERE id=$1 AND (stop_reason='' OR stop_reason<>$2)
 RETURNING id`, taskID, StopReasonTokenBudget).Scan(&id)
	if err != nil {
		if err == sql.ErrNoRows {
			return false, nil
		}
		return false, err
	}
	log.Printf("[token-budget] task %d: 입력 토큰 %d > 상한 %d → 중단(token_budget)", taskID, used, cap)
	return true, nil
}

// LoadTokenBudgetSetting applies task_default_max_input_tokens from settings.
// An absent row keeps the platform default; an explicit "0" disables the cap.
func (d *DB) LoadTokenBudgetSetting() {
	v, _, err := d.GetSetting(settingTaskMaxInputTokens)
	if err != nil {
		log.Printf("[token-budget] 설정 조회 실패, 기본값 %d 유지: %v", DefaultMaxInputTokens, err)
		return
	}
	v = strings.TrimSpace(v)
	if v == "" {
		SetGlobalMaxInputTokens(DefaultMaxInputTokens)
		return
	}
	n, convErr := strconv.ParseInt(v, 10, 64)
	if convErr != nil {
		log.Printf("[token-budget] 설정값이 숫자가 아닙니다(%q), 기본값 유지", v)
		SetGlobalMaxInputTokens(DefaultMaxInputTokens)
		return
	}
	SetGlobalMaxInputTokens(n)
}
