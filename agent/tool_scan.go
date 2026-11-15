package agent

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
)

// PortScanOpts configures the port_scan bridge. Enabled=false leaves the
// port_scan tool off the worker's tool list entirely.
//
// The bridge prefers nmap (TCP connect scan, no SYN) when the binary is present
// and falls back to an in-process connect scan otherwise. Every call is gated by
// the same scope allow-list as nuclei_scan (targetAllowed/hostOf), and the tool
// only reports open ports: no service probing, no banner grabbing.
type PortScanOpts struct {
	Enabled    bool
	Binary     string        // nmap executable path or name (default "nmap")
	Timeout    time.Duration // whole-scan wall clock (0 = 120s)
	MaxTargets int           // cap on targets per call (0 = 8)
}

// portScanConcurrency bounds the pure-Go connect scan dials in flight.
const portScanConcurrency = 64

// portScanDialTimeout is the per-(target,port) connect timeout for the fallback.
const portScanDialTimeout = 1 * time.Second

// maxPortScanPorts caps how many ports one call may enumerate.
const maxPortScanPorts = 1000

// ResolveBinary resolves the configured nmap binary, falling back to PATH.
func (o PortScanOpts) ResolveBinary() string {
	if b := strings.TrimSpace(o.Binary); b != "" {
		return b
	}
	if p, err := exec.LookPath("nmap"); err == nil {
		return p
	}
	return "nmap"
}

// hasBinary reports whether the resolved nmap can actually be executed.
func (o PortScanOpts) hasBinary() bool {
	_, err := exec.LookPath(o.ResolveBinary())
	return err == nil
}

// portScanEntry is one open port on one target.
type portScanEntry struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
	Banner  string `json:"banner,omitempty"`
}

// portScanTarget is the per-target result shape returned to the model.
type portScanTarget struct {
	Target    string          `json:"target"`
	OpenPorts []portScanEntry `json:"open_ports"`
	Error     string          `json:"error,omitempty"`
}

type portScanOutcome struct {
	Engine    string           `json:"engine"` // "nmap" or "connect"
	Targets   []portScanTarget `json:"targets"`
	Ports     string           `json:"ports"`
	ElapsedMS int64            `json:"elapsed_ms"`
	Stderr    string           `json:"stderr_tail,omitempty"`
	ExitCode  int              `json:"exit_code"`
}

// portScanTop200 is the built-in "top200" port set (nmap's most common ports
// plus the usual service ports), so the tool works without an nmap install.
var portScanTop200 = []int{
	7, 9, 13, 21, 22, 23, 25, 26, 37, 53, 79, 80, 81, 88, 106, 110, 111, 113, 119,
	135, 139, 143, 144, 179, 199, 389, 427, 443, 444, 445, 465, 513, 514, 515, 543,
	544, 548, 554, 587, 631, 646, 873, 990, 993, 995, 1025, 1026, 1027, 1028, 1029,
	1110, 1433, 1720, 1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128,
	3306, 3389, 3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631,
	5666, 5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8009, 8080, 8081, 8443,
	8888, 9100, 9999, 10000, 32768, 49152, 49153, 49154, 49155, 49156, 49157,
	50000, 55555,
}

// parsePortSpec turns "22,80,443" / "80-90" / "top200" / "top1000" into a sorted,
// de-duplicated port list. An empty spec means top200.
func parsePortSpec(spec string) ([]int, error) {
	spec = strings.TrimSpace(strings.ToLower(spec))
	switch spec {
	case "", "top200", "top":
		return append([]int(nil), portScanTop200...), nil
	case "top1000":
		out := make([]int, 0, 1000)
		for p := 1; p <= 1000; p++ {
			out = append(out, p)
		}
		return append(out, portScanTop200...), nil
	}
	seen := map[int]bool{}
	var out []int
	add := func(p int) {
		if p < 1 || p > 65535 || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if i := strings.Index(part, "-"); i > 0 {
			lo, errLo := strconv.Atoi(strings.TrimSpace(part[:i]))
			hi, errHi := strconv.Atoi(strings.TrimSpace(part[i+1:]))
			if errLo != nil || errHi != nil || lo > hi {
				return nil, fmt.Errorf("포트 범위를 해석할 수 없습니다: %q", part)
			}
			for p := lo; p <= hi && p <= 65535; p++ {
				add(p)
			}
			continue
		}
		p, err := strconv.Atoi(part)
		if err != nil {
			return nil, fmt.Errorf("포트를 해석할 수 없습니다: %q", part)
		}
		add(p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("유효한 포트가 없습니다")
	}
	if len(out) > maxPortScanPorts {
		sort.Ints(out)
		out = out[:maxPortScanPorts]
	}
	sort.Ints(out)
	return out, nil
}

// nmapRun is the subset of `nmap -oX -` output we decode.
type nmapRun struct {
	Hosts []struct {
		Addresses []struct {
			Addr string `xml:"addr,attr"`
			Type string `xml:"type,attr"`
		} `xml:"address"`
		Ports []struct {
			Protocol string `xml:"protocol,attr"`
			PortID   int    `xml:"portid,attr"`
			State    struct {
				State string `xml:"state,attr"`
			} `xml:"state"`
			Service struct {
				Name string `xml:"name,attr"`
			} `xml:"service"`
		} `xml:"ports>port"`
	} `xml:"host"`
}

// parseNmapXML extracts open TCP ports per host from `nmap -oX -` output.
func parseNmapXML(data []byte) (map[string][]portScanEntry, error) {
	var run nmapRun
	if err := xml.Unmarshal(data, &run); err != nil {
		return nil, fmt.Errorf("nmap XML 출력을 해석할 수 없습니다: %v", err)
	}
	out := map[string][]portScanEntry{}
	for _, h := range run.Hosts {
		addr := ""
		for _, a := range h.Addresses {
			if a.Type == "ipv4" || a.Type == "ipv6" {
				addr = a.Addr
				break
			}
		}
		if addr == "" && len(h.Addresses) > 0 {
			addr = h.Addresses[0].Addr
		}
		if addr == "" {
			continue
		}
		for _, p := range h.Ports {
			if !strings.EqualFold(p.State.State, "open") {
				continue
			}
			if p.Protocol != "" && !strings.EqualFold(p.Protocol, "tcp") {
				continue
			}
			out[addr] = append(out[addr], portScanEntry{Port: p.PortID, Service: p.Service.Name})
		}
		sort.Slice(out[addr], func(i, j int) bool { return out[addr][i].Port < out[addr][j].Port })
	}
	return out, nil
}

// RunPortScan executes one connect scan. nmap is preferred when executable;
// otherwise the in-process connector runs. ctx or a deadline cancels it.
func RunPortScan(ctx context.Context, o PortScanOpts, targets []string, ports []int) (portScanOutcome, error) {
	targets = normalizeTargets(targets, o.MaxTargets)
	if len(targets) == 0 {
		return portScanOutcome{}, fmt.Errorf("port_scan: 최소 1개의 대상(호스트/IP)이 필요합니다")
	}
	if err := validateScanTargets(targets); err != nil {
		return portScanOutcome{}, fmt.Errorf("port_scan: 대상을 거부했습니다: %v", err)
	}
	if len(ports) == 0 {
		return portScanOutcome{}, fmt.Errorf("port_scan: 포트 목록이 비어 있습니다")
	}
	timeout := o.Timeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	started := time.Now()
	out := portScanOutcome{Engine: "connect"}
	if o.hasBinary() {
		for _, t := range targets {
			addrs := resolveDialAddrs(cctx, t)
			if len(addrs) == 0 {
				out.Targets = append(out.Targets, portScanTarget{Target: t, OpenPorts: []portScanEntry{}, Error: "주소를 해석할 수 없습니다"})
			}
			for _, addr := range addrs {
				out.Targets = append(out.Targets, portScanTarget{Target: addr, OpenPorts: []portScanEntry{}})
			}
		}
		return runNmapScan(cctx, o, out, ports, started)
	}
	for _, t := range targets {
		out.Targets = append(out.Targets, runConnectScan(cctx, t, ports))
	}
	out.Ports = portSpecLabel(ports)
	out.ElapsedMS = time.Since(started).Milliseconds()
	if cctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("port_scan: %v 내에 완료되지 않아 중단했습니다(부분 결과만 반환)", timeout)
	}
	return out, nil
}

func portSpecLabel(ports []int) string {
	if len(ports) <= 8 {
		parts := make([]string, len(ports))
		for i, p := range ports {
			parts[i] = strconv.Itoa(p)
		}
		return strings.Join(parts, ",")
	}
	return fmt.Sprintf("%d ports (%d-%d)", len(ports), ports[0], ports[len(ports)-1])
}

func runNmapScan(cctx context.Context, o PortScanOpts, out portScanOutcome, ports []int, started time.Time) (portScanOutcome, error) {
	bin := o.ResolveBinary()
	out.Engine = "nmap"
	var addrs []string
	seen := map[string]bool{}
	for _, t := range out.Targets {
		if !seen[t.Target] && t.Error == "" {
			seen[t.Target] = true
			addrs = append(addrs, t.Target)
		}
	}
	if len(addrs) == 0 {
		out.ElapsedMS = time.Since(started).Milliseconds()
		return out, nil
	}
	spec := make([]string, len(ports))
	for i, p := range ports {
		spec[i] = strconv.Itoa(p)
	}
	// -sT (connect) is used deliberately: no raw sockets, no admin rights, and
	// it keeps the scan recordable through the same PROXY/CA env as Bash.
	args := []string{"-sT", "-Pn", "-n", "--open", "-p", strings.Join(spec, ","),
		"--host-timeout", "60s", "-oX", "-"}
	for _, a := range addrs {
		arg, err := safeArgvTarget(a)
		if err != nil {
			return out, fmt.Errorf("port_scan: 대상을 거부했습니다: %v", err)
		}
		args = append(args, arg)
	}
	var stderr strings.Builder
	cmd := exec.CommandContext(cctx, bin, args...)
	cmd.Env = append(os.Environ(), "NMAP_PRIVILEGED=")
	cmd.Stderr = &stderr
	raw, err := cmd.Output()
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			return out, err
		}
	}
	parsed, perr := parseNmapXML(raw)
	if perr != nil && len(raw) > 0 {
		return out, perr
	}
	for i := range out.Targets {
		if out.Targets[i].Error != "" {
			continue
		}
		if eps, ok := parsed[out.Targets[i].Target]; ok {
			out.Targets[i].OpenPorts = eps
		}
	}
	if tail := strings.TrimSpace(stderr.String()); tail != "" {
		if r := []rune(tail); len(r) > 600 {
			tail = string(r[len(r)-600:])
		}
		out.Stderr = tail
	}
	out.Ports = portSpecLabel(ports)
	out.ElapsedMS = time.Since(started).Milliseconds()
	if cctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("port_scan: nmap 실행이 시간 내에 끝나지 않아 중단했습니다(부분 결과만 반환)")
	}
	return out, nil
}

// runConnectScan dials every (port) on one target with a bounded worker pool.
func runConnectScan(ctx context.Context, target string, ports []int) portScanTarget {
	res := portScanTarget{Target: target, OpenPorts: []portScanEntry{}}
	host := hostOf(target)
	if host == "" {
		res.Error = "대상을 해석할 수 없습니다"
		return res
	}
	dialer := &net.Dialer{Timeout: portScanDialTimeout}
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, portScanConcurrency)
	for _, p := range ports {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(p int) {
			defer wg.Done()
			defer func() { <-sem }()
			addr := net.JoinHostPort(strings.Trim(host, "[]"), strconv.Itoa(p))
			c, err := dialer.DialContext(ctx, "tcp", addr)
			if err != nil {
				return
			}
			_ = c.Close()
			mu.Lock()
			res.OpenPorts = append(res.OpenPorts, portScanEntry{Port: p})
			mu.Unlock()
		}(p)
	}
	wg.Wait()
	sort.Slice(res.OpenPorts, func(i, j int) bool { return res.OpenPorts[i].Port < res.OpenPorts[j].Port })
	return res
}

// resolveDialAddrs turns a URL/host target into the addresses nmap should be
// pointed at (brackets stripped, port dropped).
func resolveDialAddrs(ctx context.Context, target string) []string {
	h := strings.Trim(hostOf(target), "[]")
	if h == "" {
		return nil
	}
	if net.ParseIP(h) != nil {
		return []string{h}
	}
	rctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupHost(rctx, h)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	sort.Strings(addrs)
	return addrs
}

// ScaffoldPortScanTool returns the port_scan CoreTool. sessionTargets is the
// same allow-list as nuclei_scan: a target outside it is refused before any
// socket is opened.
func ScaffoldPortScanTool(o PortScanOpts, sessionTargets func() []string) actool.CoreTool {
	schema := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"targets": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "스캔할 호스트/IP (최대 8개). 반드시 현재 작업 범위 내 자산이어야 합니다.",
			},
			"ports": map[string]any{
				"type":        "string",
				"description": "쉼표 구분 포트/범위(예: 22,80,443-445) 또는 top200/top1000. 비우면 top200.",
			},
			"timeout_seconds": map[string]any{
				"type":        "integer",
				"description": "전체 스캔 제한 시간(초). 비우면 기본 120초.",
			},
		},
		"required": []any{"targets"},
	}
	run := func(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
		var a struct {
			Targets        []string `json:"targets"`
			Ports          string   `json:"ports"`
			TimeoutSeconds int      `json:"timeout_seconds"`
		}
		if err := json.Unmarshal(in, &a); err != nil {
			return actool.Text("port_scan: 인자를 해석할 수 없습니다: " + err.Error()), nil
		}
		targets := normalizeTargets(a.Targets, o.MaxTargets)
		if len(targets) == 0 {
			return actool.Errorf("port_scan: 대상이 비어 있습니다"), nil
		}
		if err := validateScanTargets(targets); err != nil {
			return actool.Text("port_scan: 대상을 거부했습니다: " + err.Error()), nil
		}
		if sessionTargets != nil {
			allowed := sessionTargets()
			var denied []string
			for _, t := range targets {
				if !targetAllowed(t, allowed) {
					denied = append(denied, t)
				}
			}
			if len(denied) > 0 {
				return actool.Text("port_scan: 작업 범위 밖 대상은 스캔할 수 없습니다: " + strings.Join(denied, ", ")), nil
			}
		}
		ports, err := parsePortSpec(a.Ports)
		if err != nil {
			return actool.Text("port_scan: " + err.Error()), nil
		}
		opts := o
		if a.TimeoutSeconds > 0 {
			opts.Timeout = time.Duration(a.TimeoutSeconds) * time.Second
		}
		res, sErr := RunPortScan(ctx, opts, targets, ports)
		b, _ := json.Marshal(res)
		out := string(b)
		if sErr != nil {
			out += "\n\n경고: " + sErr.Error()
		}
		return actool.Text(out), nil
	}
	return actool.Build(actool.Spec{
		Name:        "port_scan",
		Description: "대상의 TCP 포트 개방 여부를 확인합니다(TCP connect 스캔). 결과는 {target, open_ports:[{port, service?}]} 형태의 JSON 입니다. 열린 포트는 그 자체로 취약점이 아니므로, 실제 확인한 서비스/배너만 record_fact 으로 기록하세요.",
		Schema:      schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: run,
	})
}
