package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"path/filepath"
	"regexp"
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
	if !strings.Contains(offlineReview.Model, OfflineEngineName) {
		t.Fatalf("expected offline model name to contain %s, got %q", OfflineEngineName, offlineReview.Model)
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
	if !strings.Contains(html, "等保合规") {
		t.Fatalf("compliance HTML report should contain 等保合规")
	}
	if strings.Contains(html, "等保合规执行标准") || strings.Contains(html, "等保三级") {
		t.Fatalf("compliance HTML report must not contain legacy 等保合规执行标准 or 等保三级 wording")
	}
	for _, d := range complianceDomains {
		if !strings.Contains(html, d.Name) {
			t.Errorf("compliance HTML report missing domain %q", d.Name)
		}
	}
}

func TestNewBatchIDFormat(t *testing.T) {
	re := regexp.MustCompile(`^\d{14}_[A-Z]{4}$`)
	seen := map[string]bool{}
	for i := 0; i < 64; i++ {
		id := newBatchID()
		if !re.MatchString(id) {
			t.Fatalf("batch id %q does not match YYYYMMDDHHMMSS_AAAA", id)
		}
		seen[id] = true
	}
	if len(seen) < 50 {
		t.Fatalf("expected high uniqueness for random 4-letter suffix, got %d unique out of 64", len(seen))
	}
}

func readDOCXDocumentXML(t *testing.T, raw []byte) string {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatalf("invalid docx zip: %v", err)
	}
	required := map[string]bool{
		"[Content_Types].xml": false,
		"_rels/.rels":         false,
		"word/document.xml":   false,
		"word/styles.xml":     false,
	}
	var docXML string
	for _, f := range zr.File {
		if _, ok := required[f.Name]; ok {
			required[f.Name] = true
		}
		if f.Name == "word/document.xml" {
			rc, err := f.Open()
			if err != nil {
				t.Fatalf("open word/document.xml failed: %v", err)
			}
			b, err := io.ReadAll(rc)
			_ = rc.Close()
			if err != nil {
				t.Fatalf("read word/document.xml failed: %v", err)
			}
			docXML = string(b)
		}
	}
	for name, ok := range required {
		if !ok {
			t.Errorf("docx missing required entry %s", name)
		}
	}
	return docXML
}

func TestWordAndAllDataJSONExports(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewSQLStore(filepath.Join(tmpDir, "export_test.db"))
	if err != nil {
		t.Fatalf("NewSQLStore failed: %v", err)
	}
	defer store.db.Close()

	dailyRun := RunRecord{
		ID:       newBatchID(),
		Time:     "2026-12-31 09:00:00",
		TaskType: "daily",
		Trigger:  "手动触发",
		Total:    1,
		Online:   1,
		AvgScore: 95,
		OkTotal:  2,
		Results: []HostResult{
			{
				Key:       "10.0.0.10:22",
				Group:     "生产组",
				Name:      "app-01",
				IP:        "10.0.0.10",
				Port:      22,
				Reachable: true,
				Score:     95,
				Sys:       SysInfo{OS: "Ubuntu 24.04", Kernel: "6.8.0"},
				Checks: []CheckItem{
					{ID: "D01", Cat: "系统", Title: "CPU 使用率", Level: "OK", Detail: "12%"},
					{ID: "D07", Cat: "存储", Title: "磁盘使用率", Level: "WARN", Detail: "/data 85%", Advice: "清理旧日志"},
				},
			},
		},
	}
	compRun := RunRecord{
		ID:        newBatchID(),
		Time:      "2026-12-31 09:10:00",
		TaskType:  "compliance",
		Trigger:   "手动触发",
		Total:     1,
		Online:    1,
		AvgScore:  80,
		OkTotal:   1,
		CritTotal: 1,
		Results: []HostResult{
			{
				Key:       "10.0.0.10:22",
				Group:     "生产组",
				Name:      "app-01",
				IP:        "10.0.0.10",
				Port:      22,
				Reachable: true,
				Score:     80,
				Checks: []CheckItem{
					{ID: "1.11", Domain: "身份鉴别", Title: "root远程登录限制", Level: "CRIT", RiskLevel: "高", RawStatus: "不合规", Detail: "PermitRootLogin=yes", Advice: "设置 PermitRootLogin no"},
					{ID: "6.5", Domain: "系统与内核安全", Title: "ASLR随机化开启", Level: "OK", RiskLevel: "中", RawStatus: "合规", Detail: "randomize_va_space=2"},
				},
			},
		},
	}
	if err := store.InsertRun(dailyRun, 50); err != nil {
		t.Fatalf("InsertRun daily failed: %v", err)
	}
	if err := store.InsertRun(compRun, 50); err != nil {
		t.Fatalf("InsertRun compliance failed: %v", err)
	}
	if err := store.SaveTicket(FixTicket{
		ID:       "tk_1",
		HostKey:  "10.0.0.10:22",
		HostName: "app-01",
		CheckID:  "1.11",
		Title:    "root远程登录限制",
		Level:    "CRIT",
		Status:   "open",
		Reviewer: "运维",
	}); err != nil {
		t.Fatalf("SaveTicket failed: %v", err)
	}
	aiRec := generateOfflineComplianceReview(compRun, "", "", "")
	if err := store.SaveAIReview(aiRec); err != nil {
		t.Fatalf("SaveAIReview failed: %v", err)
	}

	prof := ReportProfile{Title: "数普巡检", Org: "信息中心", Inspector: "张工"}

	// 1. 日常巡检 Word 导出
	dailyDocx, err := buildReportDOCX(dailyRun, prof, "daily")
	if err != nil {
		t.Fatalf("buildReportDOCX daily failed: %v", err)
	}
	dailyXML := readDOCXDocumentXML(t, dailyDocx)
	if !strings.Contains(dailyXML, "app-01") || !strings.Contains(dailyXML, "磁盘使用率") {
		t.Fatalf("daily docx XML missing expected content")
	}

	// 2. 等保合规 Word 导出
	compDocx, err := buildReportDOCX(compRun, prof, "compliance")
	if err != nil {
		t.Fatalf("buildReportDOCX compliance failed: %v", err)
	}
	compXML := readDOCXDocumentXML(t, compDocx)
	if !strings.Contains(compXML, "等保合规") || !strings.Contains(compXML, "root远程登录限制") {
		t.Fatalf("compliance docx XML missing expected content")
	}
	if strings.Contains(compXML, "等保合规执行标准") {
		t.Fatalf("compliance docx XML must not contain 等保合规执行标准")
	}

	// 3. 自定义详情弹窗 Word 导出
	customDocx, err := buildCustomDOCX("单机明细", "批次 "+dailyRun.ID, prof, []WordCustomSection{
		{Heading: "基本信息", KV: [][2]string{{"主机", "app-01"}, {"IP", "10.0.0.10"}}},
		{Heading: "检查表", Headers: []string{"编号", "结论"}, Rows: [][]string{{"D01", "正常"}}},
	})
	if err != nil {
		t.Fatalf("buildCustomDOCX failed: %v", err)
	}
	customXML := readDOCXDocumentXML(t, customDocx)
	if !strings.Contains(customXML, "单机明细") || !strings.Contains(customXML, "app-01") {
		t.Fatalf("custom docx XML missing expected content")
	}

	// 4. AI 评估 Word 导出
	aiDocx, err := buildAIReviewDOCX(aiRec, prof)
	if err != nil {
		t.Fatalf("buildAIReviewDOCX failed: %v", err)
	}
	aiXML := readDOCXDocumentXML(t, aiDocx)
	if !strings.Contains(aiXML, "AI 等保合规评估") || !strings.Contains(aiXML, "root远程登录限制") {
		t.Fatalf("ai docx XML missing expected content")
	}

	// 5. 全量巡检与等保数据 JSON 导出
	allJSON, err := buildAllDataJSON(store)
	if err != nil {
		t.Fatalf("buildAllDataJSON failed: %v", err)
	}
	var payload AllDataExport
	if err := json.Unmarshal(allJSON, &payload); err != nil {
		t.Fatalf("unmarshal all data json failed: %v", err)
	}
	if payload.Summary.DailyRunsCount != 1 || payload.Summary.ComplianceRunsCount != 1 || payload.Summary.TicketsCount != 1 || payload.Summary.AIReviewsCount != 1 {
		t.Fatalf("unexpected all-data json summary counts: %+v", payload.Summary)
	}
	if len(payload.DailyRuns) != 1 || len(payload.ComplianceRuns) != 1 || len(payload.Tickets) != 1 || len(payload.AIReviews) != 1 {
		t.Fatalf("unexpected all-data json slices: daily=%d comp=%d tickets=%d ai=%d",
			len(payload.DailyRuns), len(payload.ComplianceRuns), len(payload.Tickets), len(payload.AIReviews))
	}

	// 6. HTTP 接口冒烟测试
	srv := &Server{store: store, defWorkers: 4, defTimeout: 10}

	rrWord := httptest.NewRecorder()
	srv.handleReportWord(rrWord, httptest.NewRequest(http.MethodGet, "/api/report/word?mode=compliance&run_id="+compRun.ID, nil))
	if rrWord.Code != http.StatusOK || !strings.Contains(rrWord.Header().Get("Content-Type"), "wordprocessingml.document") {
		t.Fatalf("handleReportWord failed: status=%d ct=%q", rrWord.Code, rrWord.Header().Get("Content-Type"))
	}
	_ = readDOCXDocumentXML(t, rrWord.Body.Bytes())

	rrPrint := httptest.NewRecorder()
	srv.handleReportPrintHTML(rrPrint, httptest.NewRequest(http.MethodGet, "/api/report/print-html?mode=daily&run_id="+dailyRun.ID, nil))
	if rrPrint.Code != http.StatusOK || !strings.Contains(rrPrint.Body.String(), "app-01") {
		t.Fatalf("handleReportPrintHTML failed: status=%d", rrPrint.Code)
	}

	rrJSON := httptest.NewRecorder()
	srv.handleExportAllJSON(rrJSON, httptest.NewRequest(http.MethodGet, "/api/data/export-json", nil))
	if rrJSON.Code != http.StatusOK || !strings.Contains(rrJSON.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("handleExportAllJSON failed: status=%d ct=%q", rrJSON.Code, rrJSON.Header().Get("Content-Type"))
	}
}

func TestSingleHardenAdviceOSAware(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewSQLStore(filepath.Join(tmpDir, "harden_ai.db"))
	if err != nil {
		t.Fatalf("NewSQLStore failed: %v", err)
	}
	defer store.db.Close()

	run := RunRecord{
		ID:       newBatchID(),
		Time:     "2026-12-31 10:00:00",
		TaskType: "compliance",
		Trigger:  "手动触发",
		Total:    2,
		Online:   2,
		Results: []HostResult{
			{
				Key:       "10.0.0.11:22",
				HostID:    "h_ubuntu",
				Name:      "ubuntu-app",
				IP:        "10.0.0.11",
				Port:      22,
				Reachable: true,
				Sys:       SysInfo{OS: "Ubuntu 24.04 LTS", Kernel: "6.8.0-45-generic", Arch: "x86_64"},
				Details:   map[string]any{"os_id": "ubuntu", "os_ver": "24.04"},
				Checks: []CheckItem{
					{ID: "4.6", Domain: "入侵防范", Title: "主机防火墙启用", Level: "CRIT", RiskLevel: "高", Detail: "ufw=inactive", Advice: "启用 ufw 防火墙"},
					{ID: "1.16", Domain: "身份鉴别", Title: "禁止 root 远程 SSH 登录", Level: "CRIT", RiskLevel: "高", Detail: "PermitRootLogin=yes", Advice: "PermitRootLogin no"},
				},
			},
			{
				Key:       "10.0.0.12:22",
				HostID:    "h_rocky",
				Name:      "rocky-db",
				IP:        "10.0.0.12",
				Port:      22,
				Reachable: true,
				Sys:       SysInfo{OS: "Rocky Linux 9.4", Kernel: "5.14.0-427.el9", Arch: "x86_64"},
				Details:   map[string]any{"os_id": "rocky", "os_ver": "9.4"},
				Checks: []CheckItem{
					{ID: "4.6", Domain: "入侵防范", Title: "主机防火墙启用", Level: "CRIT", RiskLevel: "高", Detail: "firewalld=inactive", Advice: "启用 firewalld"},
				},
			},
		},
	}
	if err := store.InsertRun(run, 50); err != nil {
		t.Fatalf("InsertRun failed: %v", err)
	}
	srv := &Server{store: store, defWorkers: 4, defTimeout: 10}

	// 1. 离线模式：Ubuntu 主机 4.6 检查项应返回 ufw / Debian/Ubuntu 适配指引
	req1 := httptest.NewRequest(http.MethodPost, "/api/ai/harden-advice", bytes.NewBufferString(`{"run_id":"`+run.ID+`","host_key":"10.0.0.11:22","check_id":"4.6"}`))
	rr1 := httptest.NewRecorder()
	srv.handleAIHardenAdvice(rr1, req1)
	if rr1.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rr1.Code)
	}
	var resp1 struct {
		OK     bool               `json:"ok"`
		Advice SingleHardenAdvice `json:"advice"`
	}
	if err := json.Unmarshal(rr1.Body.Bytes(), &resp1); err != nil || !resp1.OK {
		t.Fatalf("unexpected ubuntu advice resp: %s", rr1.Body.String())
	}
	if resp1.Advice.HostOS != "Ubuntu 24.04 LTS" || !strings.Contains(resp1.Advice.OSNote, "Ubuntu") || !strings.Contains(resp1.Advice.VerifyCommand, "ufw") {
		t.Fatalf("expected ubuntu-tailored advice, got: %+v", resp1.Advice)
	}

	// 2. 离线模式：Rocky 主机 4.6 检查项应返回 firewalld / RHEL 适配指引
	req2 := httptest.NewRequest(http.MethodPost, "/api/ai/harden-advice", bytes.NewBufferString(`{"run_id":"`+run.ID+`","host_key":"10.0.0.12:22","check_id":"4.6"}`))
	rr2 := httptest.NewRecorder()
	srv.handleAIHardenAdvice(rr2, req2)
	var resp2 struct {
		OK     bool               `json:"ok"`
		Advice SingleHardenAdvice `json:"advice"`
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &resp2); err != nil || !resp2.OK {
		t.Fatalf("unexpected rocky advice resp: %s", rr2.Body.String())
	}
	if !strings.Contains(resp2.Advice.OSNote, "RHEL") || !strings.Contains(resp2.Advice.VerifyCommand, "firewall-cmd") {
		t.Fatalf("expected rhel/firewalld-tailored advice, got: %+v", resp2.Advice)
	}

	// 3. 启用外部 LLM 时：确认 prompt 仅聚焦当前系统与当前问题
	var capturedPrompt string
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		capturedPrompt = string(body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"### Ubuntu 24.04 定向修复\n\n仅修改 PermitRootLogin no 并执行 systemctl reload ssh。"}}]}`))
	}))
	defer mockLLM.Close()

	store.SaveAIConfig(AIConfig{
		Enabled:    true,
		BaseURL:    mockLLM.URL + "/v1",
		Model:      "test-single-llm",
		TimeoutSec: 15,
	}, false)

	req3 := httptest.NewRequest(http.MethodPost, "/api/ai/harden-advice", bytes.NewBufferString(`{"run_id":"`+run.ID+`","host_key":"10.0.0.11:22","check_id":"1.16"}`))
	rr3 := httptest.NewRecorder()
	srv.handleAIHardenAdvice(rr3, req3)
	var resp3 struct {
		OK     bool               `json:"ok"`
		Advice SingleHardenAdvice `json:"advice"`
	}
	if err := json.Unmarshal(rr3.Body.Bytes(), &resp3); err != nil || !resp3.OK {
		t.Fatalf("unexpected llm single advice resp: %s", rr3.Body.String())
	}
	if resp3.Advice.Mode != "llm" || resp3.Advice.Model != "test-single-llm" || !strings.Contains(resp3.Advice.Markdown, "systemctl reload ssh") {
		t.Fatalf("unexpected llm single advice payload: %+v", resp3.Advice)
	}
	if !strings.Contains(capturedPrompt, "Ubuntu 24.04 LTS") || !strings.Contains(capturedPrompt, "1.16") {
		t.Fatalf("LLM prompt should include current OS and check_id 1.16, got: %s", capturedPrompt)
	}
}

func TestNotificationModulePersistenceAndAPI(t *testing.T) {
	if NotifyAutoCloseSeconds != 60 {
		t.Fatalf("expected hardcoded NotifyAutoCloseSeconds=60, got %d", NotifyAutoCloseSeconds)
	}
	tmpDir := t.TempDir()
	store, err := NewSQLStore(filepath.Join(tmpDir, "notify_test.db"))
	if err != nil {
		t.Fatalf("NewSQLStore failed: %v", err)
	}
	defer store.db.Close()
	srv := &Server{store: store, runner: &RunManager{}, defWorkers: 4, defTimeout: 10}

	// 1. 新增两条通知
	rr1 := httptest.NewRecorder()
	srv.handleNotifications(rr1, httptest.NewRequest(http.MethodPost, "/api/notifications",
		bytes.NewBufferString(`{"level":"success","title":"Word 报告导出成功","message":"C:\\report.docx","source":"报告导出"}`)))
	if rr1.Code != http.StatusOK {
		t.Fatalf("POST /api/notifications failed: %d", rr1.Code)
	}
	var postResp struct {
		OK           bool               `json:"ok"`
		Notification NotificationRecord `json:"notification"`
		UnreadCount  int                `json:"unread_count"`
		AutoCloseSec int                `json:"auto_close_sec"`
	}
	if err := json.Unmarshal(rr1.Body.Bytes(), &postResp); err != nil || !postResp.OK || postResp.AutoCloseSec != 60 || postResp.UnreadCount != 1 {
		t.Fatalf("unexpected POST notification response: %s", rr1.Body.String())
	}

	rr2 := httptest.NewRecorder()
	srv.handleNotifications(rr2, httptest.NewRequest(http.MethodPost, "/api/notifications",
		bytes.NewBufferString(`{"level":"error","title":"执行失败","message":"连接超时","source":"安全加固"}`)))
	if rr2.Code != http.StatusOK {
		t.Fatalf("second POST /api/notifications failed: %d", rr2.Code)
	}

	// 2. 查询全部历史通知 + /api/state 检查
	rrList := httptest.NewRecorder()
	srv.handleNotifications(rrList, httptest.NewRequest(http.MethodGet, "/api/notifications", nil))
	var listResp struct {
		OK            bool                 `json:"ok"`
		Notifications []NotificationRecord `json:"notifications"`
		UnreadCount   int                  `json:"unread_count"`
		AutoCloseSec  int                  `json:"auto_close_sec"`
	}
	if err := json.Unmarshal(rrList.Body.Bytes(), &listResp); err != nil || len(listResp.Notifications) != 2 || listResp.UnreadCount != 2 || listResp.AutoCloseSec != 60 {
		t.Fatalf("unexpected GET notifications response: %s", rrList.Body.String())
	}

	rrState := httptest.NewRecorder()
	srv.handleState(rrState, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	var stateResp struct {
		Notifications       []NotificationRecord `json:"notifications"`
		UnreadNotifications int                  `json:"unread_notifications"`
		NotifyAutoCloseSec  int                  `json:"notify_auto_close_sec"`
	}
	if err := json.Unmarshal(rrState.Body.Bytes(), &stateResp); err != nil || len(stateResp.Notifications) != 2 || stateResp.UnreadNotifications != 2 || stateResp.NotifyAutoCloseSec != 60 {
		t.Fatalf("unexpected /api/state notification fields: %+v", stateResp)
	}

	// 3. 单条确认 & 全部确认
	rrAck1 := httptest.NewRecorder()
	srv.handleNotificationsAck(rrAck1, httptest.NewRequest(http.MethodPost, "/api/notifications/ack",
		bytes.NewBufferString(`{"id":"`+postResp.Notification.ID+`"}`)))
	if store.CountUnreadNotifications() != 1 {
		t.Fatalf("expected 1 unread after single ack, got %d", store.CountUnreadNotifications())
	}

	rrAckAll := httptest.NewRecorder()
	srv.handleNotificationsAck(rrAckAll, httptest.NewRequest(http.MethodPost, "/api/notifications/ack",
		bytes.NewBufferString(`{"all":true}`)))
	if store.CountUnreadNotifications() != 0 {
		t.Fatalf("expected 0 unread after ack all, got %d", store.CountUnreadNotifications())
	}

	// 4. 单条删除 & 全部清空
	rrDel1 := httptest.NewRecorder()
	srv.handleNotifications(rrDel1, httptest.NewRequest(http.MethodDelete, "/api/notifications?id="+postResp.Notification.ID, nil))
	rem, _ := store.ListNotifications(0)
	if len(rem) != 1 {
		t.Fatalf("expected 1 remaining notification after single delete, got %d", len(rem))
	}

	rrDelAll := httptest.NewRecorder()
	srv.handleNotifications(rrDelAll, httptest.NewRequest(http.MethodDelete, "/api/notifications?all=1", nil))
	remAll, _ := store.ListNotifications(0)
	if len(remAll) != 0 {
		t.Fatalf("expected 0 notifications after clear all, got %d", len(remAll))
	}
}

func TestAIOpinionHistoryAndReportIntegration(t *testing.T) {
	re := regexp.MustCompile(`^AI_\d{14}_[A-Z]{4}$`)
	for i := 0; i < 16; i++ {
		id := newAIBatchID()
		if !re.MatchString(id) {
			t.Fatalf("AI batch id %q does not match AI_YYYYMMDDHHMMSS_AAAA", id)
		}
	}

	tmpDir := t.TempDir()
	store, err := NewSQLStore(filepath.Join(tmpDir, "ai_report_test.db"))
	if err != nil {
		t.Fatalf("NewSQLStore failed: %v", err)
	}
	defer store.db.Close()

	compRun := RunRecord{
		ID:       newBatchID(),
		Time:     "2026-12-31 11:00:00",
		TaskType: "compliance",
		Trigger:  "手动触发",
		Total:    1,
		Online:   1,
		AvgScore: 70,
		Results: []HostResult{
			{
				Key:       "10.0.0.88:22",
				HostID:    "h88",
				Name:      "prod-web",
				IP:        "10.0.0.88",
				Port:      22,
				Reachable: true,
				Score:     70,
				Sys:       SysInfo{OS: "Ubuntu 24.04 LTS", Kernel: "6.8.0", Arch: "x86_64"},
				Details:   map[string]any{"os_id": "ubuntu", "os_ver": "24.04"},
				Checks: []CheckItem{
					{ID: "1.16", Domain: "身份鉴别", Title: "禁止 root 远程 SSH 登录", Level: "CRIT", RiskLevel: "高", Detail: "PermitRootLogin=yes", Advice: "PermitRootLogin no"},
				},
			},
		},
	}
	if err := store.InsertRun(compRun, 50); err != nil {
		t.Fatalf("InsertRun failed: %v", err)
	}
	srv := &Server{store: store, runner: &RunManager{}, defWorkers: 4, defTimeout: 10}

	// 1. 生成单条安全加固 AI 意见 -> 应自动持久化至所有 AI 历史记录，ID 符合 AI_日期时间_4位随机字母
	rrSingle := httptest.NewRecorder()
	srv.handleAIHardenAdvice(rrSingle, httptest.NewRequest(http.MethodPost, "/api/ai/harden-advice",
		bytes.NewBufferString(`{"run_id":"`+compRun.ID+`","host_key":"10.0.0.88:22","check_id":"1.16"}`)))
	if rrSingle.Code != http.StatusOK {
		t.Fatalf("handleAIHardenAdvice failed: %d", rrSingle.Code)
	}
	var singleResp struct {
		OK     bool               `json:"ok"`
		Advice SingleHardenAdvice `json:"advice"`
		Review AIComplianceReview `json:"review"`
	}
	if err := json.Unmarshal(rrSingle.Body.Bytes(), &singleResp); err != nil || !singleResp.OK {
		t.Fatalf("unexpected single advice resp: %s", rrSingle.Body.String())
	}
	if !re.MatchString(singleResp.Advice.ID) || singleResp.Review.ID != singleResp.Advice.ID {
		t.Fatalf("expected matching AI_ ID, got advice=%q review=%q", singleResp.Advice.ID, singleResp.Review.ID)
	}

	// 2. 再生成整批 AI 合规评估 -> 两条历史记录都应保留在全量列表中
	rrBulk := httptest.NewRecorder()
	srv.handleAICompliance(rrBulk, httptest.NewRequest(http.MethodPost, "/api/ai/compliance",
		bytes.NewBufferString(`{"run_id":"`+compRun.ID+`","mode":"offline"}`)))
	var bulkResp struct {
		OK     bool               `json:"ok"`
		Review AIComplianceReview `json:"review"`
	}
	if err := json.Unmarshal(rrBulk.Body.Bytes(), &bulkResp); err != nil || !bulkResp.OK || !re.MatchString(bulkResp.Review.ID) {
		t.Fatalf("unexpected bulk AI review resp: %s", rrBulk.Body.String())
	}

	allAI, err := store.ListAIReviews(0)
	if err != nil || len(allAI) != 2 {
		t.Fatalf("expected 2 persisted AI opinions (single + bulk), got %d (err=%v)", len(allAI), err)
	}

	// 3. 导出独立 AI Word 报告 -> 文件名以 AI_日期时间_4位随机字母.docx 命名且内容含报告编号
	rrAIWord := httptest.NewRecorder()
	srv.handleAIWord(rrAIWord, httptest.NewRequest(http.MethodGet, "/api/export/ai-word?id="+singleResp.Advice.ID, nil))
	if rrAIWord.Code != http.StatusOK {
		t.Fatalf("handleAIWord failed: %d", rrAIWord.Code)
	}
	cd := rrAIWord.Header().Get("Content-Disposition")
	if !strings.Contains(cd, singleResp.Advice.ID+".docx") {
		t.Fatalf("expected Content-Disposition to contain %s.docx, got %q", singleResp.Advice.ID, cd)
	}
	aiDocXML := readDOCXDocumentXML(t, rrAIWord.Body.Bytes())
	if !strings.Contains(aiDocXML, singleResp.Advice.ID) {
		t.Fatalf("AI docx should contain report ID %s", singleResp.Advice.ID)
	}

	// 4. 导出合规批次 Word 报告与打印 HTML -> 均应自动包含「三、关联 AI 修改意见汇总」及 AI 报告编号
	rrCompWord := httptest.NewRecorder()
	srv.handleReportWord(rrCompWord, httptest.NewRequest(http.MethodGet, "/api/report/word?mode=compliance&run_id="+compRun.ID, nil))
	if rrCompWord.Code != http.StatusOK {
		t.Fatalf("handleReportWord failed: %d", rrCompWord.Code)
	}
	compDocXML := readDOCXDocumentXML(t, rrCompWord.Body.Bytes())
	if !strings.Contains(compDocXML, "关联 AI 修改意见汇总") || !strings.Contains(compDocXML, singleResp.Advice.ID) || !strings.Contains(compDocXML, bulkResp.Review.ID) {
		t.Fatalf("compliance Word report missing linked AI modification opinions")
	}

	rrCompPrint := httptest.NewRecorder()
	srv.handleReportPrintHTML(rrCompPrint, httptest.NewRequest(http.MethodGet, "/api/report/print-html?mode=compliance&run_id="+compRun.ID, nil))
	if rrCompPrint.Code != http.StatusOK || !strings.Contains(rrCompPrint.Body.String(), "关联 AI 修改意见汇总") || !strings.Contains(rrCompPrint.Body.String(), singleResp.Advice.ID) {
		t.Fatalf("compliance Print HTML missing linked AI modification opinions")
	}
}

func TestOfflineOpsEngineAndSelectableAIAnalysis(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := NewSQLStore(filepath.Join(tmpDir, "offline_engine_test.db"))
	if err != nil {
		t.Fatalf("NewSQLStore failed: %v", err)
	}
	defer store.db.Close()

	dailyRun := RunRecord{
		ID:       newBatchID(),
		Time:     "2026-12-31 12:00:00",
		TaskType: "daily",
		Trigger:  "手动触发",
		Total:    1,
		Online:   1,
		AvgScore: 76,
		Results: []HostResult{
			{
				Key:       "10.0.1.10:22",
				HostID:    "h_daily_1",
				Name:      "ops-node-01",
				IP:        "10.0.1.10",
				Port:      22,
				Reachable: true,
				Score:     76,
				Sys:       SysInfo{OS: "Ubuntu 24.04 LTS", Kernel: "6.8.0", Arch: "x86_64"},
				Details:   map[string]any{"os_id": "ubuntu", "os_ver": "24.04"},
				Checks: []CheckItem{
					{ID: "D07", Cat: "磁盘/inode/IO", Title: "磁盘分区容量", Level: "WARN", Detail: "/var 使用率 88%", Advice: "清理过期日志"},
					{ID: "D11B", Cat: "网络/端口", Title: "对外暴露高危端口检查", Level: "CRIT", Detail: "0.0.0.0:6379 Redis 对外暴露", Advice: "限制监听地址与防火墙"},
					{ID: "D02", Cat: "CPU", Title: "CPU 使用率", Level: "OK", Detail: "15%"},
				},
			},
		},
	}
	compRun := RunRecord{
		ID:       newBatchID(),
		Time:     "2026-12-31 12:05:00",
		TaskType: "compliance",
		Trigger:  "手动触发",
		Total:    1,
		Online:   1,
		AvgScore: 72,
		Results: []HostResult{
			{
				Key:       "10.0.1.10:22",
				HostID:    "h_daily_1",
				Name:      "ops-node-01",
				IP:        "10.0.1.10",
				Port:      22,
				Reachable: true,
				Score:     72,
				Sys:       SysInfo{OS: "Ubuntu 24.04 LTS", Kernel: "6.8.0", Arch: "x86_64"},
				Details:   map[string]any{"os_id": "ubuntu", "os_ver": "24.04"},
				Checks: []CheckItem{
					{ID: "1.16", Domain: "身份鉴别", Title: "禁止 root 远程 SSH 登录", Level: "CRIT", RiskLevel: "高", Detail: "PermitRootLogin=yes", Advice: "设置 PermitRootLogin no"},
					{ID: "4.6", Domain: "入侵防范", Title: "主机防火墙启用", Level: "CRIT", RiskLevel: "高", Detail: "ufw=inactive", Advice: "启用 ufw"},
				},
			},
		},
	}
	if err := store.InsertRun(dailyRun, 50); err != nil {
		t.Fatalf("InsertRun daily failed: %v", err)
	}
	if err := store.InsertRun(compRun, 50); err != nil {
		t.Fatalf("InsertRun compliance failed: %v", err)
	}
	srv := &Server{store: store, runner: &RunManager{}, defWorkers: 4, defTimeout: 10}

	// 1. 验证「数普离线智能运维专家引擎 (offline)」元信息与 109 条知识规则
	rrInfo := httptest.NewRecorder()
	srv.handleOfflineEngineInfo(rrInfo, httptest.NewRequest(http.MethodGet, "/api/offline-engine/info", nil))
	if rrInfo.Code != http.StatusOK {
		t.Fatalf("GET /api/offline-engine/info failed: %d", rrInfo.Code)
	}
	var infoResp struct {
		OK                bool              `json:"ok"`
		Engine            OfflineEngineInfo `json:"engine"`
		ExternalAIReady   bool              `json:"external_ai_ready"`
		FallbackGuarantee bool              `json:"fallback_guarantee"`
	}
	if err := json.Unmarshal(rrInfo.Body.Bytes(), &infoResp); err != nil || !infoResp.OK {
		t.Fatalf("unexpected offline engine info resp: %s", rrInfo.Body.String())
	}
	if infoResp.Engine.Name != OfflineEngineName || infoResp.Engine.DailyRuleCount != 28 || infoResp.Engine.CompRuleCount != 81 || infoResp.Engine.TotalRuleCount != 109 || len(infoResp.Engine.Rules) != 109 {
		t.Fatalf("unexpected offline engine counts: name=%q daily=%d comp=%d total=%d rules=%d",
			infoResp.Engine.Name, infoResp.Engine.DailyRuleCount, infoResp.Engine.CompRuleCount, infoResp.Engine.TotalRuleCount, len(infoResp.Engine.Rules))
	}
	if infoResp.ExternalAIReady || !infoResp.FallbackGuarantee {
		t.Fatalf("expected external_ai_ready=false and fallback_guarantee=true")
	}

	// 2. 验证 /api/state 包含 offline_engine 元信息
	rrState := httptest.NewRecorder()
	srv.handleState(rrState, httptest.NewRequest(http.MethodGet, "/api/state", nil))
	var stateResp struct {
		OfflineEngine OfflineEngineInfo `json:"offline_engine"`
	}
	if err := json.Unmarshal(rrState.Body.Bytes(), &stateResp); err != nil || stateResp.OfflineEngine.Name != OfflineEngineName {
		t.Fatalf("expected /api/state to include offline_engine=%q, got %+v", OfflineEngineName, stateResp.OfflineEngine)
	}

	// 3. 验证无外部 AI 时，选择日常巡检的特定项目分类（磁盘/inode/IO）-> 自动使用离线引擎兜底且仅分析选中项目 D07
	rrDaily := httptest.NewRecorder()
	srv.handleAIAnalyze(rrDaily, httptest.NewRequest(http.MethodPost, "/api/ai/analyze",
		bytes.NewBufferString(`{"analysis_type":"daily","categories":["daily:磁盘/inode/IO"],"mode":"auto"}`)))
	if rrDaily.Code != http.StatusOK {
		t.Fatalf("POST /api/ai/analyze daily failed: %d", rrDaily.Code)
	}
	var dailyResp struct {
		OK                  bool               `json:"ok"`
		Review              AIComplianceReview `json:"review"`
		UsedOfflineFallback bool               `json:"used_offline_fallback"`
		FallbackReason      string             `json:"fallback_reason"`
	}
	if err := json.Unmarshal(rrDaily.Body.Bytes(), &dailyResp); err != nil || !dailyResp.OK {
		t.Fatalf("unexpected daily analyze resp: %s", rrDaily.Body.String())
	}
	if !dailyResp.UsedOfflineFallback || dailyResp.Review.Model != OfflineEngineName {
		t.Fatalf("expected automatic offline fallback to %s, got fallback=%v model=%q", OfflineEngineName, dailyResp.UsedOfflineFallback, dailyResp.Review.Model)
	}
	if len(dailyResp.Review.Items) != 1 || dailyResp.Review.Items[0].CheckID != "D07" {
		t.Fatalf("expected only selected category item D07, got %+v", dailyResp.Review.Items)
	}
	if !strings.Contains(dailyResp.Review.Markdown, "日常运维巡检") {
		t.Fatalf("expected Chinese analysis type label in Markdown, got: %s", dailyResp.Review.Markdown)
	}

	// 4. 验证综合分析（日常巡检 + 等保合规）按精确勾选检查项过滤 + 外部 AI 异常失败时无缝回退离线专家引擎
	failLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "upstream unavailable", http.StatusBadGateway)
	}))
	defer failLLM.Close()
	store.SaveAIConfig(AIConfig{
		Enabled:    true,
		BaseURL:    failLLM.URL + "/v1",
		Model:      "broken-llm",
		TimeoutSec: 5,
	}, false)

	rrAll := httptest.NewRecorder()
	srv.handleAIAnalyze(rrAll, httptest.NewRequest(http.MethodPost, "/api/ai/analyze",
		bytes.NewBufferString(`{"analysis_type":"all","check_ids":["D11B","1.16"],"mode":"llm"}`)))
	if rrAll.Code != http.StatusOK {
		t.Fatalf("POST /api/ai/analyze all failed: %d", rrAll.Code)
	}
	var allResp struct {
		OK                  bool               `json:"ok"`
		Review              AIComplianceReview `json:"review"`
		UsedOfflineFallback bool               `json:"used_offline_fallback"`
		FallbackReason      string             `json:"fallback_reason"`
	}
	if err := json.Unmarshal(rrAll.Body.Bytes(), &allResp); err != nil || !allResp.OK {
		t.Fatalf("unexpected combined analyze resp: %s", rrAll.Body.String())
	}
	if !allResp.UsedOfflineFallback || allResp.Review.Model != OfflineEngineName || !strings.Contains(allResp.FallbackReason, "外部 AI 调用失败") {
		t.Fatalf("expected LLM failure to fall back to offline engine, got fallback=%v model=%q reason=%q",
			allResp.UsedOfflineFallback, allResp.Review.Model, allResp.FallbackReason)
	}
	if len(allResp.Review.Items) != 2 {
		t.Fatalf("expected exactly 2 selected items (D11B + 1.16), got %d: %+v", len(allResp.Review.Items), allResp.Review.Items)
	}
	gotIDs := map[string]bool{allResp.Review.Items[0].CheckID: true, allResp.Review.Items[1].CheckID: true}
	if !gotIDs["D11B"] || !gotIDs["1.16"] {
		t.Fatalf("expected D11B and 1.16, got %+v", gotIDs)
	}
	reAI := regexp.MustCompile(`^AI_\d{14}_[A-Z]{4}$`)
	if !reAI.MatchString(allResp.Review.ID) {
		t.Fatalf("expected AI_ batch id, got %q", allResp.Review.ID)
	}
	allReviews, err := store.ListAIReviews(0)
	if err != nil || len(allReviews) != 2 {
		t.Fatalf("expected 2 saved AI reviews in history, got %d (err=%v)", len(allReviews), err)
	}
}


