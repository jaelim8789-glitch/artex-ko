package agent

import (
	"context"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// TestDetectionCheckRejectsCrossTask pins the engagement isolation rule: a
// worker may only inspect its own task's recorded traffic.
func TestDetectionCheckRejectsCrossTask(t *testing.T) {
	var asked []int64
	tool := ScaffoldDetectionCheckTool(DetectionCheckOpts{}, func(taskID int64) ([]DetectionExchange, error) {
		asked = append(asked, taskID)
		return nil, nil
	})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 7, ExplorationID: 1, IntentID: 3})

	res, err := tool.Call(ctx, []byte("{\"task_id\":99}"), &actool.ToolContext{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected cross-task refusal, got %+v", res)
	}
	if len(asked) != 0 {
		t.Fatalf("resolver must not be called for a foreign task, got %v", asked)
	}

	if _, err := tool.Call(ctx, []byte("{\"task_id\":7}"), &actool.ToolContext{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(asked) != 1 || asked[0] != 7 {
		t.Fatalf("expected resolver to run for task 7, got %v", asked)
	}
}

// TestDetectionCheckDefaultsToCurrentTask: omitting task_id uses the run's task.
func TestDetectionCheckDefaultsToCurrentTask(t *testing.T) {
	var asked []int64
	tool := ScaffoldDetectionCheckTool(DetectionCheckOpts{}, func(taskID int64) ([]DetectionExchange, error) {
		asked = append(asked, taskID)
		return nil, nil
	})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 12})
	if _, err := tool.Call(ctx, []byte("{}"), &actool.ToolContext{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(asked) != 1 || asked[0] != 12 {
		t.Fatalf("expected resolver to run for task 12, got %v", asked)
	}
}
