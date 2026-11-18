package server

import (
	"strconv"

	"github.com/Autumn-27/artex/db"
)

// writeApprovalRules splits the task's write-approval rules the way the gate
// consumes them: ask rules hold a write request (db.SeedTaskWriteApprovalRules
// seeds one when the task was created with task_approval_for_write), and the
// task's allow rules are the exceptions. ok is false when the task has no ask
// rule, i.e. the gate is off — the caller then leaves the context untouched.
func writeApprovalRules(as *db.AssetStore, taskID string) (ask, allow []db.AssetInterceptRule, ok bool) {
	if as == nil {
		return nil, nil, false
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil, false
	}
	rules, err := as.ListTaskInterceptRules(id)
	if err != nil {
		return nil, nil, false
	}
	for _, r := range rules {
		switch {
		case r.Action == "ask" && r.Enabled:
			ask = append(ask, r)
		case r.Action == "allow" && r.Enabled:
			allow = append(allow, r)
		}
	}
	return ask, allow, len(ask) > 0
}
