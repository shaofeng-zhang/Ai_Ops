package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestCollectScriptRsyslogRemoved(t *testing.T) {
	if strings.Contains(collectScript, "rsyslog_remote") {
		t.Fatalf("collectScript should no longer contain rsyslog_remote collection")
	}
	if strings.Contains(collectScript, "systemctl is-active rsyslog") {
		t.Fatalf("collectScript should no longer query rsyslog service")
	}
	if fix, ok := hardenFixes["S09"]; !ok {
		t.Fatalf("expected S09 harden rule to exist")
	} else if strings.Contains(fix.Build(""), "rsyslog") {
		t.Fatalf("S09 harden rule should not reference rsyslog, got: %s", fix.Build(""))
	}
}

func TestAIConfigEncryptionAndComplianceReview(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewSQLStore(filepath.Join(tmpDir, "test.db"))
	if err != nil {
		t.Fatalf("NewSQLStore failed: %v", err)
	}
	defer store.db.Close()

	// 1. 验证 AI API Key 加密存储与脱敏读取
	store.SaveAIConfig(AIConfig{
		Enabled:    true,
		BaseURL:    "http://127.0.0.1:11434/v1",
		Model:      "qwen2.5:7b",
		APIKey:     "sk-secret-1234567890",
		TimeoutSec: 45,
	}, false)

	rawSetting := store.getSetting("ai_config")
	if strings.Contains(rawSetting, "sk-secret-1234567890") {
		t.Fatalf("API key must be encrypted in SQLite settings, got plaintext")
	}
	safeCfg := store.GetSafeAIConfig()
	if !safeCfg.HasAPIKey || safeCfg.APIKeyMasked != "sk-s****7890" {
		t.Fatalf("unexpected safe AI config: %+v", safeCfg)
	}
	plainCfg := store.GetAIConfig()
	if plainCfg.APIKey != "sk-secret-1234567890" {
		t.Fatalf("decrypted API key mismatch: got %q", plainCfg.APIKey)
	}

	// 2. 验证离线合规评估及修改意见生成（含 MANUAL/NA/NOPERM 不应误计为不合规项）
	run := RunRecord{
		ID:       "run_comp_1",
		Time:     "2026-12-28 03:00:00",
		TaskType: "compliance",
		Results: []HostResult{
			{
				Key:  "h1",
				Name: "web-01",
				IP:   "10.0.0.10",
				Checks: []CheckItem{
					{ID: "1.11", Domain: "身份鉴别", Title: "root远程登录限制", Level: "CRIT", RiskLevel: "高", RawStatus: "不合规", Detail: "PermitRootLogin=yes", Advice: "设置 PermitRootLogin prohibit-password"},
					{ID: "3.2", Domain: "安全审计", Title: "auditd审计服务状态", Level: "WARN", RiskLevel: "高", RawStatus: "部分合规", Detail: "auditd=inactive", Advice: "systemctl enable --now auditd"},
					{ID: "5.2", Domain: "恶意代码防范", Title: "木马/后门线索排查", Level: "MANUAL", RiskLevel: "高", RawStatus: "待人工确认", Detail: "待人工复核"},
					{ID: "8.1", Domain: "数据安全与备份恢复", Title: "重要数据加密保护", Level: "NA", RiskLevel: "中", RawStatus: "不适用", Detail: "不适用"},
					{ID: "9.2", Domain: "特权账号与运维安全", Title: "sudo NOPASSWD 配置", Level: "NOPERM", RiskLevel: "高", RawStatus: "无法检测", Detail: "非 root 无权读取"},
					{ID: "6.5", Domain: "系统与内核安全", Title: "ASLR随机化开启", Level: "OK", RiskLevel: "中", RawStatus: "合规", Detail: "randomize_va_space=2"},
				},
			},
		},
	}
	_ = store.InsertRun(run, 10)

	offlineReview := generateOfflineComplianceReview(run, "", "", "")
	if offlineReview.RiskLevel != "HIGH" {
		t.Fatalf("expected HIGH risk level, got %s", offlineReview.RiskLevel)
	}
	if len(offlineReview.Items) != 2 {
		t.Fatalf("expected 2 actionable non-compliant items (excluding MANUAL/NA/NOPERM), got %d", len(offlineReview.Items))
	}
	if offlineReview.Items[0].CheckID != "1.11" || offlineReview.Items[0].Priority != "P0 紧急" {
		t.Fatalf("expected CRIT 1.11 sorted first with P0 priority, got %+v", offlineReview.Items[0])
	}
	if !strings.Contains(offlineReview.Model, "GB/T 22239-2019") {
		t.Fatalf("expected offline model name to reference GB/T 22239-2019, got %q", offlineReview.Model)
	}
	if !strings.Contains(offlineReview.Summary, "待人工确认 1") {
		t.Fatalf("expected offline summary to mention 待人工确认 count, got %q", offlineReview.Summary)
	}
	if strings.Contains(offlineReview.Markdown, "等保三级") {
		t.Fatalf("offline markdown must not contain legacy 等保三级 wording")
	}

	// 3. 验证通过 HTTP API + Mock OpenAI 服务端完成 AI 一键合规评估
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Errorf("unexpected LLM path: %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer sk-secret-1234567890" {
			t.Errorf("unexpected auth header: %s", r.Header.Get("Authorization"))
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"# AI 合规结论\n\n优先关闭 SSH root 登录并启动 auditd 审计服务。"}}]}`))
	}))
	defer mockLLM.Close()

	store.SaveAIConfig(AIConfig{
		Enabled:    true,
		BaseURL:    mockLLM.URL + "/v1",
		Model:      "mock-llm",
		TimeoutSec: 15,
	}, false) // 保留原有加密 key

	srv := &Server{store: store, defWorkers: 4, defTimeout: 10}
	req := httptest.NewRequest(http.MethodPost, "/api/ai/compliance", bytes.NewBufferString(`{"mode":"llm"}`))
	rr := httptest.NewRecorder()
	srv.handleAICompliance(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rr.Code, rr.Body.String())
	}
	var resp struct {
		OK     bool               `json:"ok"`
		Review AIComplianceReview `json:"review"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("unexpected compliance API response: %s", rr.Body.String())
	}
	if resp.Review.Mode != "llm" || resp.Review.Model != "mock-llm" || !strings.Contains(resp.Review.Markdown, "优先关闭 SSH root 登录") {
		t.Fatalf("unexpected LLM review payload: %+v", resp.Review)
	}
	savedList, err := store.ListAIReviews(10)
	if err != nil || len(savedList) != 1 {
		t.Fatalf("expected 1 persisted AI review, got %d (err=%v)", len(savedList), err)
	}
}

func TestComplianceScriptAIOPSModeAndParser(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("POSIX sh compliance script test runs on linux")
	}
	out, err := exec.Command("sh", "scripts/linux_compliance_check.sh", "--aiops").Output()
	if err != nil {
		t.Fatalf("running linux_compliance_check.sh --aiops failed: %v", err)
	}
	h := Host{ID: "h_local", Group: "测试组", Name: "local-linux", IP: "127.0.0.1", Port: 22}
	hr := evaluateComplianceScriptOutput(h, string(out), 120, "fp-test")
	if !hr.Reachable {
		t.Fatalf("expected reachable host result")
	}
	if len(hr.Checks) != 81 {
		t.Fatalf("expected 81 GB/T 22239-2019 checks, got %d", len(hr.Checks))
	}

	seenDomains := map[string]int{}
	for _, c := range hr.Checks {
		seenDomains[c.Domain]++
		if (c.Level == "CRIT" || c.Level == "WARN") && strings.TrimSpace(c.Advice) == "" {
			t.Errorf("check %s (%s) is %s but has empty Advice", c.ID, c.Title, c.Level)
		}
	}
	for _, d := range complianceDomains {
		if seenDomains[d.Name] == 0 {
			t.Errorf("expected domain %q to have checks, got 0", d.Name)
		}
	}
	eff := len(hr.Checks) - hr.NACnt - hr.NoPermCnt
	if eff < 1 {
		eff = 1
	}
	wantScore := (hr.OkCnt*100 + hr.PartCnt*50) / eff
	if hr.Score != wantScore {
		t.Errorf("score mismatch: got %d, want %d (ok=%d part=%d eff=%d)", hr.Score, wantScore, hr.OkCnt, hr.PartCnt, eff)
	}
}

func TestComplianceScriptCategoryFilterAndRemoteBuilder(t *testing.T) {
	if runtime.GOOS == "linux" {
		out, err := exec.Command("sh", "scripts/linux_compliance_check.sh", "--aiops", "--cats", "ident privops").Output()
		if err != nil {
			t.Fatalf("filtered compliance script failed: %v", err)
		}
		hr := evaluateComplianceScriptOutput(Host{ID: "h2", Name: "filtered", IP: "127.0.0.1", Port: 22}, string(out), 50, "")
		if len(hr.Checks) != 21 {
			t.Fatalf("expected 21 checks for ident(16)+privops(5), got %d", len(hr.Checks))
		}
	}

	remote := buildRemoteComplianceScript(map[string]bool{"ident": true, "mgmt": true})
	if !strings.Contains(remote, "AIOPS_CATS='ident audit'") && !strings.Contains(remote, "AIOPS_CATS='audit ident'") {
		t.Fatalf("expected legacy mgmt category to map to audit in remote script")
	}
	if !strings.Contains(remote, "AIOPS_IGNORE_SYSADMIN=1") {
		t.Fatalf("expected remote script to set AIOPS_IGNORE_SYSADMIN=1")
	}
}

func TestEnhancedDailyEvaluation(t *testing.T) {
	raw := `===SYS===
HOSTNAME=app-01
OS=CentOS Linux 7 (Core)
OS_ID=centos
OS_VER=7
KERNEL=3.10.0-1160.el7.x86_64
ARCH=x86_64
UPTIME=up 10 days
LOAD=0.50 0.40 0.30
CPU_CORES=4
PROCS=120
IPS=10.0.0.10
===CPU_USAGE===
12.5 1.0
===MEM===
MEM=8192 2048 6144
SWAP=2048 0
===DISK===
/dev/sda1|100G|30G|70G|30%|/
===INODE===
/dev/sda1|5%|/
===LISTEN===
tcp 0.0.0.0:22
tcp 0.0.0.0:6379
tcp 0.0.0.0:2375
===FAILED_SVC===
===ZOMBIE===
===SYS_ERR_LOG===
===OOM_EVENTS===
===KERNEL_BOOT===
LATEST_KERNEL=3.10.0-1160.99.1.el7.x86_64
===TMP_MOUNT_SEC===
/tmp|0777|rw,relatime
/dev/shm|1777|rw,nosuid,nodev,noexec
===PLAIN_SVC===
telnet.socket
===KERNEL_SEC===
net.ipv4.ip_forward=1
net.ipv4.tcp_syncookies=0
kernel.randomize_va_space=1
fs.suid_dumpable=1
kernel.dmesg_restrict=0
kernel.yama.ptrace_scope=0
===SESSION_SEC===
TMOUT=
UMASK=0022
===PATCH_STATE===
LAST_PATCH_DAYS=120
===SEC_SVC===
firewalld=inactive
ufw=inactive
iptables_rules=0
nft_drop=0
selinux=Disabled
apparmor=N/A
kysec=N/A
auditd=inactive
journald=active
syslog_proc=none
chronyd=active
ntpd=inactive
timesyncd=inactive
===UID0===
backdoor
===EMPTY_PWD_ACCTS===
===SSHD===
permitrootlogin prohibit-password
permitemptypasswords no
clientaliveinterval 0
===CONFIG_BASIC===
ntp_sync=yes
ulimit_n=65535
file_nr=1024
===END===
`
	h := Host{ID: "h_daily", Group: "生产组", Name: "app-01", IP: "10.0.0.10", Port: 22}
	hr := evaluateHost(h, raw, defaultThresholds(), 80, "", "daily", nil)
	byID := map[string]CheckItem{}
	for _, c := range hr.Checks {
		byID[c.ID] = c
	}

	expectedNonOK := []string{"D01B", "D09B", "D11B", "D13B", "D15B", "D16B", "D16C", "D16D", "D18B", "D18C"}
	for _, id := range expectedNonOK {
		c, ok := byID[id]
		if !ok {
			t.Errorf("missing expected daily check %s", id)
			continue
		}
		if c.Level == "OK" {
			t.Errorf("expected daily check %s to flag WARN/CRIT for test fixture, got OK (%s)", id, c.Detail)
		}
	}
	if byID["D11B"].Level != "CRIT" {
		t.Errorf("expected D11B (Redis 6379 + Docker 2375 exposed) to be CRIT, got %s", byID["D11B"].Level)
	}
	if byID["D13B"].Level != "CRIT" {
		t.Errorf("expected D13B (telnet.socket active) to be CRIT, got %s", byID["D13B"].Level)
	}
	if byID["D16B"].Level != "CRIT" {
		t.Errorf("expected D16B (extra UID=0 account) to be CRIT, got %s", byID["D16B"].Level)
	}
}

func TestHardenFixesGB22239AndReportHTML(t *testing.T) {
	requiredIDs := []string{
		"1.2", "1.3", "1.4", "1.5", "1.11", "1.16",
		"2.6", "2.8", "2.10",
		"3.2", "3.3", "3.10",
		"4.6",
		"6.1", "6.4", "6.5", "6.6", "6.7", "6.8", "6.11",
		"9.4",
		"S02", "S03", "S04", "S05", "S06", "S07", "S08", "S09", "S11",
	}
	sampleDetails := map[string]string{
		"S02": "可登录系统账户: daemon:/bin/bash",
		"S11": "运行中高危服务: telnet.socket",
	}
	for _, id := range requiredIDs {
		fix, ok := hardenFixes[id]
		if !ok {
			t.Errorf("missing hardenFixes entry for %s", id)
			continue
		}
		if strings.TrimSpace(fix.Build(sampleDetails[id])) == "" {
			t.Errorf("hardenFixes[%s] returned empty command", id)
		}
	}

	run := RunRecord{
		ID:       "run_rep_1",
		Time:     "2026-12-30 10:00:00",
		TaskType: "compliance",
		Trigger:  "手动触发",
		Total:    1,
		Online:   1,
		AvgScore: 75,
		OkTotal:   6,
		CritTotal: 1,
		WarnTotal: 2,
		Results: []HostResult{
			{
				Key:       "h1",
				Name:      "db-01",
				IP:        "10.0.0.20",
				Port:      22,
				Reachable: true,
				Score:     75,
				Checks: []CheckItem{
					{ID: "1.11", Domain: "身份鉴别", Title: "root远程登录限制", Level: "CRIT", RiskLevel: "高", RawStatus: "不合规", Detail: "PermitRootLogin=yes", Advice: "限制 root 登录"},
					{ID: "5.1", Domain: "恶意代码防范", Title: "防病毒/EDR安全代理", Level: "WARN", RiskLevel: "高", RawStatus: "不合规", Detail: "未检出防病毒代理"},
					{ID: "9.4", Domain: "特权账号与运维安全", Title: "sudo命令日志记录", Level: "OK", RiskLevel: "中", RawStatus: "合规", Detail: "已启用"},
				},
			},
		},
	}
	html := buildReportHTML(run, ReportProfile{Title: "测试合规报告", Org: "测试单位", Inspector: "运维"}, "compliance")
	if !strings.Contains(html, "GB/T 22239-2019") {
		t.Fatalf("compliance HTML report should contain GB/T 22239-2019")
	}
	if strings.Contains(html, "等保三级") {
		t.Fatalf("compliance HTML report must not contain legacy 等保三级 wording")
	}
	for _, d := range complianceDomains {
		if !strings.Contains(html, d.Name) {
			t.Errorf("compliance HTML report missing domain %q", d.Name)
		}
	}
}

