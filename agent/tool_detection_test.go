package agent

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
)

// detectionTestCorpus is the repo's real detections/ tree.
func detectionTestCorpus(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs("../detections")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func detectionExchangesFixture() []DetectionExchange {
	return []DetectionExchange{
		{ID: "e1", TS: 100, URL: "http://10.0.0.5/", Raw: "GET / HTTP/1.1\r\nHost: 10.0.0.5\r\nUser-Agent: artex-enrich/1.0\r\n\r\n"},
		{ID: "e2", TS: 101, URL: "http://10.0.0.5/admin", Raw: "GET /admin HTTP/1.1\r\nHost: 10.0.0.5\r\nUser-Agent: Mozilla/5.0\r\n\r\n"},
	}
}

func TestRunDetectionCheckNoisyOnRealCorpus(t *testing.T) {
	res := RunDetectionCheck(detectionTestCorpus(t), detectionExchangesFixture())
	if res["evaluated"] != 2 {
		t.Fatalf("evaluated = %v, want 2", res["evaluated"])
	}
	if res["verdict"] != "noisy" {
		t.Fatalf("verdict = %v, want noisy (the enrich UA is in the corpus)", res["verdict"])
	}
	if _, ok := res["guidance"]; !ok {
		t.Fatal("a noisy verdict must carry guidance for the worker")
	}
	hits, _ := res["hits"].([]any)
	if len(hits) == 0 {
		t.Fatal("want hits")
	}
	first, _ := hits[0].(map[string]any)
	for _, k := range []string{"rule_id", "matched_at", "url"} {
		if _, ok := first[k]; !ok {
			t.Errorf("hit is missing %q: %+v", k, first)
		}
	}
	if first["url"] != "http://10.0.0.5/" {
		t.Errorf("hit url = %v, want the matching exchange's url", first["url"])
	}
}

func TestRunDetectionCheckQuietOnPlainTraffic(t *testing.T) {
	res := RunDetectionCheck(detectionTestCorpus(t), detectionExchangesFixture()[1:])
	if res["verdict"] != "quiet" {
		t.Fatalf("verdict = %v, want quiet for a plain browser request", res["verdict"])
	}
	if _, ok := res["guidance"]; ok {
		t.Error("a quiet verdict must not carry worker guidance")
	}
}

func TestRunDetectionCheckEmptyTraffic(t *testing.T) {
	res := RunDetectionCheck(detectionTestCorpus(t), nil)
	if res["verdict"] != "quiet" || res["evaluated"] != 0 {
		t.Fatalf("empty traffic must be a quiet 0-evaluation, got %+v", res)
	}
}

// A missing corpus must say so instead of claiming the traffic is quiet.
func TestRunDetectionCheckMissingCorpusSaysSo(t *testing.T) {
	res := RunDetectionCheck(filepath.Join(t.TempDir(), "nope"), detectionExchangesFixture())
	if res["verdict"] != "quiet" {
		t.Fatalf("verdict = %v", res["verdict"])
	}
	if _, ok := res["note"]; !ok {
		t.Fatal("a corpus that failed to load must be reported, not silently treated as no detections")
	}
}

func TestScaffoldDetectionCheckToolDefaultsToCurrentTask(t *testing.T) {
	var gotTask int64
	tool := ScaffoldDetectionCheckTool(
		DetectionCheckOpts{Enabled: true, CorpusDir: detectionTestCorpus(t)},
		func(taskID int64) ([]DetectionExchange, error) {
			gotTask = taskID
			return detectionExchangesFixture(), nil
		})
	ctx := WithRunInfo(context.Background(), RunInfo{TaskID: 42})
	res, err := tool.Call(ctx, json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if res.IsError {
		t.Fatalf("unexpected tool error: %s", res.Flatten())
	}
	if gotTask != 42 {
		t.Fatalf("resolver got task %d, want the current task 42", gotTask)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("result is not JSON: %v (%s)", err, res.Flatten())
	}
	if out["verdict"] != "noisy" || out["task_id"] != float64(42) {
		t.Fatalf("unexpected result: %s", res.Flatten())
	}
	if !strings.Contains(res.Flatten(), "guidance") {
		t.Fatal("noisy result must include guidance")
	}
}

func TestScaffoldDetectionCheckToolExplicitTaskAndLimit(t *testing.T) {
	tool := ScaffoldDetectionCheckTool(
		DetectionCheckOpts{Enabled: true, CorpusDir: detectionTestCorpus(t)},
		func(taskID int64) ([]DetectionExchange, error) {
			if taskID != 7 {
				t.Fatalf("resolver got task %d, want 7", taskID)
			}
			return detectionExchangesFixture(), nil
		})
	res, err := tool.Call(context.Background(), json.RawMessage(`{"task_id":7,"limit":1}`), nil)
	if err != nil || res.IsError {
		t.Fatalf("call failed: %v %v", err, res.Flatten())
	}
	var out map[string]any
	_ = json.Unmarshal([]byte(res.Flatten()), &out)
	if out["evaluated"] != float64(1) {
		t.Fatalf("limit=1 must evaluate one exchange, got %v", out["evaluated"])
	}
}

// With no task in context and no task_id the tool must refuse, not guess.
func TestScaffoldDetectionCheckToolRefusesWithoutTask(t *testing.T) {
	tool := ScaffoldDetectionCheckTool(
		DetectionCheckOpts{Enabled: true, CorpusDir: detectionTestCorpus(t)},
		func(int64) ([]DetectionExchange, error) { return nil, nil })
	res, err := tool.Call(context.Background(), json.RawMessage(`{}`), nil)
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("want a refusal, got %q", res.Flatten())
	}
}

// resolve == nil (recording off / host not wired) must answer with a tool error.
func TestScaffoldDetectionCheckToolNilResolver(t *testing.T) {
	tool := ScaffoldDetectionCheckTool(DetectionCheckOpts{Enabled: true}, nil)
	res, err := tool.Call(context.Background(), json.RawMessage(`{"task_id":1}`), nil)
	if err != nil {
		t.Fatalf("unexpected transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("want a tool error, got %q", res.Flatten())
	}
}
