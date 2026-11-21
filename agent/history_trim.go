package agent

// history_trim.go: 입력 토큰 절감을 위한 "오래된 도구 결과 절단(trim)".
//
// 배경(실측): worker 1회 호출 평균 입력 ~28K 토큰이고, 매 호출마다 이전 대화
// 전체(도구 결과 포함)를 다시 보낸다. 큰 HTML/JSON 응답이 계속 쌓이면 입력이
// 커진다. SDK(norma)에는 compaction.Pre 의 MicroCompact 가 있으나
// compactableTools 목록이 claude-code 도구명("Read","Bash",...) 고정이라 이
// 프로그램의 snake_case 도구명(http_probe, port_scan, ...)에는 적용되지 않는다.
//
// 방식: 세션 대화 배열/DB 는 건드리지 않고, 요청 직전(Provider 호출 경계)에만
// 최근 N개를 제외한 도구 결과 본문을 짧은 요약 텍스트로 치환한다. 원본은 세션
// 히스토리(=DB)에 그대로 남아 있으므로, 잃어도 되는 것은 없다(원하면 재호출).
//
// 보존 규칙: 최근 trimKeepRecentResults 개 결과는 절단하지 않고, finding 증거·오류
// 메시지가 담긴 결과는 나이와 무관하게 절단하지 않는다(아래 명시적 표식 기준).

import (
	"context"
	"fmt"
	"iter"
	"strings"

	"github.com/Autumn-27/norma/llm"
)

const (
	// trimKeepRecentResults is how many of the most recent tool results are
	// always sent in full. Kept small on purpose: the most recent result is what
	// the model acts on next, and older-but-still-recent results are usually
	// superseded by it.
	trimKeepRecentResults = 2
	// trimKeepHeadChars / trimKeepTailChars are the head/tail slices preserved
	// inside a trimmed result, so the tool call context (URL, status) and the
	// end of the output stay readable.
	trimKeepHeadChars = 200
	trimKeepTailChars = 100
	// trimThresholdChars is the minimum size worth trimming: a result already
	// shorter than this is left alone (the marker would not save anything).
	trimThresholdChars = 400
)

// trimEvidenceMarkers list substrings whose presence in a result marks it as
// evidence / error output that must never be trimmed: findings, error lines, and
// exception traces.
var trimEvidenceMarkers = []string{
	"finding", "Finding", "FINDING",
	"error", "Error", "ERROR", "panic:", "Traceback", "Exception",
}

// trimToolResults returns a copy of msgs with old tool-result bodies replaced by
// a short summary. It is total and fail-safe: any structural surprise leaves the
// affected block (or the whole request) untouched.
func trimToolResults(msgs []llm.Message) []llm.Message {
	type pos struct{ msg, blk int }
	positions := make([]pos, 0, len(msgs))
	for mi, m := range msgs {
		for bi := range m.Content {
			if m.Content[bi].Type == llm.BlockToolResult {
				positions = append(positions, pos{mi, bi})
			}
		}
	}
	if len(positions) <= trimKeepRecentResults {
		return msgs
	}
	cut := len(positions) - trimKeepRecentResults
	var out []llm.Message
	for pi := 0; pi < cut; pi++ {
		p := positions[pi]
		body := toolResultText(msgs[p.msg].Content[p.blk])
		if len(body) < trimThresholdChars || containsEvidence(body) {
			continue
		}
		if out == nil {
			out = cloneMessages(msgs)
		}
		out[p.msg].Content[p.blk].Content = []llm.ContentBlock{llm.TextBlock(summarizeToolResult(body))}
	}
	if out == nil {
		return msgs
	}
	return out
}

// toolResultText flattens a tool_result block's nested text for measurement.
func toolResultText(b llm.ContentBlock) string {
	var sb strings.Builder
	for _, cb := range b.Content {
		if cb.Type == llm.BlockText {
			sb.WriteString(cb.Text)
		}
	}
	return sb.String()
}

// containsEvidence reports whether s carries output that must stay verbatim.
func containsEvidence(s string) bool {
	for _, mk := range trimEvidenceMarkers {
		if strings.Contains(s, mk) {
			return true
		}
	}
	return false
}

// summarizeToolResult replaces a large body with a head/tail excerpt plus a
// pointer back to the full output.
func summarizeToolResult(s string) string {
	head := s[:min(trimKeepHeadChars, len(s))]
	tail := s
	if len(s) > trimKeepTailChars {
		tail = s[len(s)-trimKeepTailChars:]
	}
	return fmt.Sprintf("[도구 결과 %d자 — 오래되어 절단(head %d자 / tail %d자 유지, 중략 %d자)]\n%s\n…[중략]…\n%s",
		len(s), len(head), len(tail), len(s)-len(head)-len(tail), head, tail)
}

// cloneMessages deep-copies the message slice and every block's content slice so
// trimming never mutates the session's history array.
func cloneMessages(msgs []llm.Message) []llm.Message {
	out := make([]llm.Message, len(msgs))
	for i, m := range msgs {
		out[i] = m
		out[i].Content = append([]llm.ContentBlock(nil), m.Content...)
		for j := range out[i].Content {
			out[i].Content[j].Content = append([]llm.ContentBlock(nil), m.Content[j].Content...)
		}
	}
	return out
}

// trimmingProvider applies trimToolResults to every request before it reaches the
// real provider. Session history and the DB are untouched — only the wire view.
type trimmingProvider struct {
	inner llm.Provider
}

func (p trimmingProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	req.Messages = trimRequestMessages(req.Messages)
	return p.inner.Stream(ctx, req)
}

func (p trimmingProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	req.Messages = trimRequestMessages(req.Messages)
	return p.inner.Complete(ctx, req)
}

func trimRequestMessages(msgs []llm.Message) []llm.Message {
	return trimToolResults(llm.MessagesForAPI(msgs))
}
