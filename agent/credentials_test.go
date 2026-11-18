package agent

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

const ftpBackupFixture = `# vsftpd backup /etc/ftpd_backup.conf
listen_port=21
ftp_username=deploy_ftp
ftp_password=FtpP@ss!2024
admin_user=root_admin
admin_pass=Adm1n#Secret99
# mysql dump header
CREATE TABLE users (id int, login varchar(64), passwd varchar(255));
INSERT INTO users VALUES (1,'jsmith','JsmithPw!77');
DATABASE_PASSWORD='DbRootPw#123'
`

func TestParseCredentialJSONExtractsFtpBackup(t *testing.T) {
	raw := `{"ftp":{"user":"deploy_ftp","password":"FtpP@ss!2024"},"db":[{"username":"jsmith","pwd":"JsmithPw!77"}]}`
	accounts, ok := ParseCredentialJSON(raw)
	if !ok || len(accounts) != 2 {
		t.Fatalf("expected 2 accounts, got ok=%v %+v", ok, accounts)
	}
	if accounts[1].Username != "deploy_ftp" || accounts[1].Password != "FtpP@ss!2024" {
		t.Fatalf("ftp pair mixed up: %+v", accounts[1])
	}
	if accounts[0].Username != "jsmith" || accounts[0].Password != "JsmithPw!77" {
		t.Fatalf("db pair mixed up: %+v", accounts[0])
	}
}

func TestValidateRejectsValuesNotInRaw(t *testing.T) {
	accounts := []CredentialAccount{
		{Username: "deploy_ftp", Password: "FtpP@ss!2024"},
		{Username: "admin", Password: "P@ssw0rd_Zz"},  // 원문에 없는 비밀번호(환각)
		{Username: "root_admin", Password: "hunter2"}, // 비밀번호 환각
		{Username: "ghost", Password: "FtpP@ss!2024"}, // 사용자명 환각
		{Username: "root_admin", Password: "Adm1n#Secret99"},
	}
	out, dropped, err := ValidateCredentialAccounts(ftpBackupFixture, accounts, 20)
	if err != nil {
		t.Fatalf("validate: %v", err)
	}
	if len(out) != 2 || dropped != 3 {
		t.Fatalf("expected 2 kept / 3 dropped, got %d / %d (%+v)", len(out), dropped, out)
	}
	for _, a := range out {
		if !strings.Contains(ftpBackupFixture, a.Password) {
			t.Fatalf("kept an ungrounded password: %+v", a)
		}
	}
}

func TestValidateURLEncodedAndEmptyInput(t *testing.T) {
	raw := "user=bob&pwd=Pa%40ssw0rd%2521&note=none"
	out, _, err := ValidateCredentialAccounts(raw, []CredentialAccount{{Username: "bob", Password: "Pa@ssw0rd%21"}}, 20)
	if err != nil || len(out) != 1 {
		t.Fatalf("url-decoded value should be grounded: %v %+v", err, out)
	}
	// 빈 원문/빈 묶음/계정명만 있는 묶음은 안전하게 버린다.
	out, dropped, err := ValidateCredentialAccounts("", []CredentialAccount{{}, {Username: "bob"}, {Password: "x"}}, 20)
	if err != nil {
		t.Fatalf("empty raw must not error: %v", err)
	}
	if len(out) != 0 || dropped != 3 {
		t.Fatalf("expected all dropped, got %d/%d", len(out), dropped)
	}
}

func TestMaskCredentialValueHidesSecret(t *testing.T) {
	for _, sec := range []string{"FtpP@ss!2024", "Adm1n#Secret99", "short12"} {
		m := maskCredentialValue(sec)
		if strings.Contains(m, sec) {
			t.Fatalf("mask leaks secret: %q -> %q", sec, m)
		}
	}
	if maskCredentialValue("FtpP@ss!2024") != "Ft***"+credentialFinger("FtpP@ss!2024") {
		t.Fatalf("unexpected mask form: %q", maskCredentialValue("FtpP@ss!2024"))
	}
	if credentialUsernameMask("root_admin") != "roo***" {
		t.Fatalf("username mask: %q", credentialUsernameMask("root_admin"))
	}
	if got := maskCredentialLeaks("see ftp://deploy_ftp:FtpP%40ss@10.0.0.5/x"); strings.Contains(got, "deploy_ftp:FtpP") {
		t.Fatalf("url userinfo leak: %q", got)
	}
}

type fakeCredProv struct {
	reply string
	stop  string
	req   llm.CompletionRequest
}

func (f *fakeCredProv) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func (f *fakeCredProv) Complete(_ context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	f.req = req
	return llm.Message{Role: llm.RoleAssistant, Content: []llm.ContentBlock{llm.TextBlock(f.reply)}}, f.stop, llm.Usage{InputTokens: 10, OutputTokens: 5}, nil
}

func TestExtractCredentialsMasksModelOutput(t *testing.T) {
	prov := &fakeCredProv{reply: "```json\n{\"accounts\":[" +
		"{\"label\":\"ftp\",\"username\":\"deploy_ftp\",\"password\":\"FtpP@ss!2024\",\"endpoint\":\"10.0.0.5\"}," +
		"{\"username\":\"admin\",\"password\":\"Password1!\"}," +
		"{\"username\":\"root_admin\",\"password\":\"Adm1n#Secret99\"}]}\n```"}
	out, err := ExtractCredentialsFromRaw(context.Background(), prov, ExtractCredentialOpts{Raw: ftpBackupFixture}, 0)
	if err != nil {
		t.Fatalf("extract: %v", err)
	}
	// endpoint(10.0.0.5)는 원문에 없으므로 묶음 단위로 버려진다(환각 거부).
	if out.Method != "model" || len(out.Accounts) != 1 || out.Dropped != 2 {
		t.Fatalf("expected 1 grounded / 2 hallucinated: %+v", out)
	}
	if out.Accounts[0].UsernameLen != len("root_admin") {
		t.Fatalf("wrong account kept: %+v", out.Accounts[0])
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "FtpP@ss!2024") || strings.Contains(string(b), "Adm1n#Secret99") || strings.Contains(string(b), "deploy_ftp") || strings.Contains(string(b), "root_admin") {
		t.Fatalf("result JSON leaks a secret or full username: %s", b)
	}
	if len(prov.req.System) == 0 || !strings.Contains(prov.req.System[0], "JSON") {
		t.Fatalf("prompt not passed as system: %+v", prov.req.System)
	}
	if prov.req.Thinking != "disabled" {
		t.Fatalf("extraction call must not spend thinking tokens: %q", prov.req.Thinking)
	}
}

func TestExtractCredentialsGuards(t *testing.T) {
	if _, err := ExtractCredentialsFromRaw(context.Background(), &fakeCredProv{reply: "{}"}, ExtractCredentialOpts{}, 0); err == nil {
		t.Fatal("empty raw must be refused")
	}
	if _, err := ExtractCredentialsFromRaw(context.Background(), &fakeCredProv{reply: "{}"}, ExtractCredentialOpts{Raw: strings.Repeat("A", credentialRawMaxBytes+1)}, 0); err == nil {
		t.Fatal("oversized raw must be refused")
	}
	if _, err := ExtractCredentialsFromRaw(context.Background(), nil, ExtractCredentialOpts{Raw: "user=x&pass=y"}, 0); err == nil {
		t.Fatal("nil provider on non-JSON raw must be refused")
	}
	if _, err := ExtractCredentialsFromRaw(context.Background(), &fakeCredProv{reply: "not json", stop: "max_tokens"}, ExtractCredentialOpts{Raw: "user=x&pass=y"}, 0); err == nil {
		t.Fatal("truncated model output must be refused")
	}
	// JSON 경로는 모델 없이도 동작하고, 상한을 지킨다.
	raw, _ := json.Marshal(map[string]string{"user": "bob", "password": "PaSSw0rdLong"})
	out, err := ExtractCredentialsFromRaw(context.Background(), nil, ExtractCredentialOpts{Raw: string(raw), MaxItems: 1}, 0)
	if err != nil || out.Method != "rules" || len(out.Accounts) != 1 {
		t.Fatalf("rules path: %v %+v", err, out)
	}
}

func TestExtractJSONFeedsSprayCandidates(t *testing.T) {
	raw := `{"ftp":{"user":"deploy_ftp","password":"FtpP@ss!2024"}}`
	accounts, _, err := extractCredentialsFull(context.Background(), nil, ExtractCredentialOpts{Raw: raw}, 0)
	if err != nil || len(accounts) != 1 {
		t.Fatalf("extract: %v %+v", err, accounts)
	}
	users, passes, rejected := credentialGroundPairs(raw, []string{accounts[0].Username, "guessed"}, []string{accounts[0].Password})
	if rejected != 1 || len(users) != 1 || len(passes) != 1 {
		t.Fatalf("grounding: users=%v passes=%v rejected=%d", users, passes, rejected)
	}
	out, err := RunCredentialSpray(context.Background(), WebAttackOpts{},
		CredentialOpts{Enabled: true, AcceptExtracted: true},
		"http://127.0.0.1:1", "http://127.0.0.1:1/login", "POST", "u", "p", "", "", "", users, passes)
	if err != nil {
		t.Fatalf("spray with extracted candidates: %v", err)
	}
	if out.Attempts != 1 {
		t.Fatalf("expected exactly one attempt, got %d", out.Attempts)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "FtpP@ss!2024") {
		t.Fatalf("spray result leaks the extracted password: %s", b)
	}
}

func TestCredentialGroundPairsDropsUngrounded(t *testing.T) {
	users, passes, rejected := credentialGroundPairs(ftpBackupFixture,
		[]string{"deploy_ftp", "made_up_user"}, []string{"FtpP@ss!2024", "Guess123!"})
	if rejected != 2 {
		t.Fatalf("expected 2 rejected, got %d", rejected)
	}
	if len(users) != 1 || users[0] != "deploy_ftp" || len(passes) != 1 || passes[0] != "FtpP@ss!2024" {
		t.Fatalf("grounding kept wrong values: %v %v", users, passes)
	}
}

func TestCredentialToolExtraFieldsOnlyWhenAccepted(t *testing.T) {
	allow := func() []string { return []string{"app.example.com"} }
	ja, _ := json.Marshal(ScaffoldCredentialTool(WebAttackOpts{}, CredentialOpts{Enabled: true}, allow).InputSchema())
	if strings.Contains(string(ja), "usernames") {
		t.Fatalf("extra candidate fields must be absent when AcceptExtracted is off: %s", ja)
	}
	jb, _ := json.Marshal(ScaffoldCredentialTool(WebAttackOpts{}, CredentialOpts{Enabled: true, AcceptExtracted: true}, allow).InputSchema())
	if !strings.Contains(string(jb), "usernames") || !strings.Contains(string(jb), "\"raw\"") {
		t.Fatalf("extra candidate fields must appear when AcceptExtracted is on: %s", jb)
	}
}

func TestCredentialSprayMasksResult(t *testing.T) {
	out, err := RunCredentialSpray(context.Background(), WebAttackOpts{},
		CredentialOpts{Enabled: true, Usernames: "deploy_ftp", Passwords: "FtpP@ss!2024", Delay: 0, MaxAttempts: 1},
		"http://127.0.0.1:1", "http://127.0.0.1:1/login", "POST", "u", "p", "", "", "", nil, nil)
	if err != nil {
		// 연결 실패는 결과에 오류로 기록될 뿐이므로 도달하면 안 된다.
		t.Fatalf("spray should record the attempt, got %v", err)
	}
	b, _ := json.Marshal(out)
	if strings.Contains(string(b), "FtpP@ss!2024") || strings.Contains(string(b), "deploy_ftp") {
		t.Fatalf("spray result leaks credentials: %s", b)
	}
}
