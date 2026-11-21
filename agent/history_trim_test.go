package agent

import (
	"context"
	"fmt"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// toolPairMsgs builds n tool_use/tool_result exchanges of bodyLen chars each.
// Every body is large, plain (non-evidence) output.
func toolPairMsgs(n, bodyLen int) []llm.Message {
	msgs := []llm.Message{llm.UserText("intent: probe the target")}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("call-%d", i)
		body := strings.Repeat(fmt.Sprintf("row%04d ", i), 4)
		for len(body) < bodyLen {
			body += body
		}
		body = body[:bodyLen]
		msgs = append(msgs,
			llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: id, Name: "http_probe", Input: []byte(`{}`)}}},
			llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: id, Content: []llm.ContentBlock{llm.TextBlock(body)}}}},
		)
	}
	return msgs
}

func totalChars(msgs []llm.Message) int { return len(flattenAll(msgs)) }

func flattenAll(msgs []llm.Message) string {
	var sb strings.Builder
	for _, m := range msgs {
		for _, b := range m.Content {
			sb.WriteString(b.Text)
			for _, c := range b.Content {
				sb.WriteString(c.Text)
			}
		}
	}
	return sb.String()
}

func lastResultsText(msgs []llm.Message, n int) []string {
	var out []string
	for i := len(msgs) - 1; i >= 0 && len(out) < n; i-- {
		for _, b := range msgs[i].Content {
			if b.Type == llm.BlockToolResult {
				out = append(out, toolResultText(b))
			}
		}
	}
	return out
}

func TestTrimToolResults_KeepsRecentAndTrimsOld(t *testing.T) {
	msgs := toolPairMsgs(12, 4000)
	before := totalChars(msgs)
	out := trimToolResults(msgs)
	after := totalChars(out)

	// 결과 12개 중 앞 7개(최근 5개 제외)가 절단돼야 한다.
	if n := strings.Count(flattenAll(out), "오래되어 절단"); n != 12-trimKeepRecentResults {
		t.Fatalf("trimmed results = %d, want %d", n, 12-trimKeepRecentResults)
	}
	for _, s := range lastResultsText(out, trimKeepRecentResults) {
		if strings.Contains(s, "오래되어 절단") {
			t.Fatalf("recent result was trimmed")
		}
	}
	if after >= before/2 {
		t.Fatalf("trim ineffective: before=%d after=%d", before, after)
	}
	if totalChars(msgs) != before {
		t.Fatalf("input history was mutated")
	}
}

func TestTrimToolResults_PreservesIntentEvidenceAndErrors(t *testing.T) {
	msgs := toolPairMsgs(3, 4000)
	msgs = append(msgs,
		llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "f", Name: "report_finding"}}},
		llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "f",
			Content: []llm.ContentBlock{llm.TextBlock("finding recorded: 2102 " + strings.Repeat("x", 3000))}}}},
		llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{{Type: llm.BlockToolUse, ID: "e", Name: "bash"}}},
		llm.Message{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "e",
			Content: []llm.ContentBlock{llm.TextBlock("Error: connection refused " + strings.Repeat("y", 3000))}}}},
	)
	msgs = append(msgs, toolPairMsgs(6, 4000)...)
	out := trimToolResults(msgs)
	all := flattenAll(out)
	if !strings.Contains(all, "finding recorded: 2102") {
		t.Fatalf("finding evidence was trimmed")
	}
	if !strings.Contains(all, "Error: connection refused") {
		t.Fatalf("error message was trimmed")
	}
	if !strings.Contains(all, "intent: probe the target") {
		t.Fatalf("intent content was trimmed")
	}
}

func TestTrimToolResults_SmallResultsUntouched(t *testing.T) {
	msgs := toolPairMsgs(10, 50)
	out := trimToolResults(msgs)
	if flattenAll(out) != flattenAll(msgs) {
		t.Fatalf("small results must not be trimmed")
	}
}

func TestTrimToolResults_FewResultsNoOp(t *testing.T) {
	msgs := toolPairMsgs(trimKeepRecentResults, 4000)
	if out := trimToolResults(msgs); flattenAll(out) != flattenAll(msgs) {
		t.Fatalf("fewer than keep-recent results must be untouched")
	}
}

// faultyBlock exercises the fail-safe path: a malformed tool_result (no content)
// must neither panic nor alter the rest of the request.
func TestTrimToolResults_MalformedBlocksFailSafe(t *testing.T) {
	msgs := toolPairMsgs(8, 4000)
	msgs = append([]llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{{Type: llm.BlockToolResult, ToolUseID: "orphan"}}}}, msgs...)
	out := trimToolResults(msgs)
	if out[0].Content[0].Type != llm.BlockToolResult || len(out[0].Content[0].Content) != 0 {
		t.Fatalf("malformed block was rewritten: %+v", out[0].Content[0])
	}
}

// captureProvider records the request it receives so the wrapper's effect is
// observed at the wire boundary.
type captureProvider struct{ seen []llm.Message }

func (p *captureProvider) Stream(_ context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	p.seen = req.Messages
	return func(func(llm.StreamEvent, error) bool) {}
}
func (p *captureProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	p.seen = req.Messages
	return llm.Message{}, "", llm.Usage{}, nil
}

func TestTrimmingProvider_TrimsWireNotHistory(t *testing.T) {
	inner := &captureProvider{}
	prov := trimmingProvider{inner: inner}
	msgs := toolPairMsgs(10, 4000)
	before := totalChars(msgs)
	_, _, _, err := prov.Complete(context.Background(), llm.CompletionRequest{Messages: msgs})
	if err != nil {
		t.Fatal(err)
	}
	after := totalChars(inner.seen)
	if after >= before {
		t.Fatalf("wire view not trimmed: before=%d after=%d", before, after)
	}
	if totalChars(msgs) != before {
		t.Fatalf("caller history mutated")
	}
	t.Logf("wire view: %d -> %d chars (≈%d → ≈%d tokens) = -%.1f%%",
		before, after, before/4, after/4, 100*float64(before-after)/float64(before))
}
