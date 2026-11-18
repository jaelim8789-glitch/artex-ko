package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
)

func TestCredentialOptsAcceptExtractedDefaultOff(t *testing.T) {
	// pg 가 nil 이면 스위치가 꺼진 것과 같다: 도구가 아예 없어야 한다.
	if opts := credentialOptsFromPG(nil); opts != nil {
		t.Fatalf("nil pg must disable credential_attack, got %+v", opts)
	}
	// 기본값 계약: AcceptExtracted 는 명시적으로 켜기 전까지 false 이며, 그래야
	// 도구 스키마에 모델이 채울 수 있는 후보 필드가 생기지 않는다.
	var zero agent.CredentialOpts
	if zero.AcceptExtracted {
		t.Fatal("CredentialOpts.AcceptExtracted must default to false")
	}
}
