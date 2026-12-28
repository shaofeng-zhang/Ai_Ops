package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseSyslogRFC3164And5424(t *testing.T) {
	e1 := ParseSyslogLine("<34>Dec 28 03:15:01 web-01 sshd[1234]: Failed password for invalid user admin from 192.168.1.99 port 55221 ssh2", "192.168.1.10", "udp")
	if e1.Facility != 4 || e1.FacName != "auth" || e1.Severity != 2 || e1.SevName != "CRIT" {
		t.Fatalf("unexpected PRI parse: fac=%d(%s) sev=%d(%s)", e1.Facility, e1.FacName, e1.Severity, e1.SevName)
	}
	if e1.Hostname != "web-01" || e1.AppName != "sshd" || e1.PID != "1234" {
		t.Fatalf("unexpected RFC3164 fields: %+v", e1)
	}

	e2 := ParseSyslogLine("<165>1 2026-12-28T03:15:02Z db-01 postgres 8821 ID47 - Out of memory: Killed process 8821 (postgres)", "10.0.0.5", "tcp")
	if e2.Hostname != "db-01" || e2.AppName != "postgres" || e2.PID != "8821" || e2.Severity != 5 {
		t.Fatalf("unexpected RFC5424 fields: %+v", e2)
	}
	if !strings.Contains(e2.Message, "Out of memory") {
		t.Fatalf("unexpected RFC5424 message: %q", e2.Message)
	}
}

func TestSyslogUDPAndTCPReceiverAndArchive(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := openSQLStore(filepath.Join(tmpDir, "ailogs.db"))
	if err != nil {
		t.Fatalf("openSQLStore failed: %v", err)
	}
	defer store.Close()

	// 查找本地空闲端口（生产默认 514，单元测试用非特权随机端口验证真实 UDP/TCP 收包链路）
	udpProbe, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	udpPort := udpProbe.LocalAddr().(*net.UDPAddr).Port
	_ = udpProbe.Close()

	tcpProbe, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	tcpPort := tcpProbe.Addr().(*net.TCPAddr).Port
	_ = tcpProbe.Close()

	archDir := filepath.Join(tmpDir, "archive_logs")
	cfg := SyslogConfig{
		BindAddr:      "127.0.0.1",
		EnableUDP:     true,
		UDPPort:       udpPort,
		EnableTCP:     true,
		TCPPort:       tcpPort,
		ArchiveToFile: true,
		ArchiveDir:    archDir,
		RetentionDays: 30,
		MaxLogs:       10000,
	}

	rcv := newSyslogReceiver(store)
	if err := rcv.Start(cfg); err != nil {
		t.Fatalf("SyslogReceiver.Start failed: %v", err)
	}
	defer rcv.Stop()

	// 发送 UDP 测试日志
	if err := rcv.SendTestSyslog("udp", "udp test message"); err != nil {
		t.Fatalf("SendTestSyslog UDP failed: %v", err)
	}
	// 发送 TCP 测试日志
	tcpConn, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", tcpPort), 2*time.Second)
	if err != nil {
		t.Fatalf("TCP dial failed: %v", err)
	}
	_, _ = tcpConn.Write([]byte("<38>Dec 28 03:20:00 app-01 sshd[900]: Failed password for root from 10.1.2.3 port 4421 ssh2\n"))
	_ = tcpConn.Close()

	// 等待异步接收落库
	deadline := time.Now().Add(3 * time.Second)
	var total int64
	for time.Now().Before(deadline) {
		_, total, _ = store.QueryLogs(LogFilter{Severity: -1, MaxSev: -1, Page: 1, PageSize: 20})
		if total >= 2 {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	if total < 2 {
		t.Fatalf("expected >= 2 stored logs from UDP+TCP, got %d", total)
	}

	// 检查本地按日 .log 归档文件已生成
	archFile := filepath.Join(archDir, fmt.Sprintf("syslog-%s.log", time.Now().Format("2006-01-02")))
	data, err := os.ReadFile(archFile)
	if err != nil || !strings.Contains(string(data), "Failed password for root") {
		t.Fatalf("expected archived log file with content, err=%v, data=%q", err, string(data))
	}
}

func TestRemoteInspectParserAndForwardScript(t *testing.T) {
	raw := `===RSYSLOG_SVC===
rsyslog=active
journald=active
rsyslog_remote=*.* @@192.168.1.100:514;
var_log_size=128M
===RECENT_LOG===
Dec 28 03:00:01 node1 systemd[1]: Started Session 12.
===END===`
	rs, jd, rules, size, prev, ok := ParseRemoteInspectOutput(raw)
	if rs != "active" || jd != "active" || rules != "*.* @@192.168.1.100:514" || size != "128M" || !ok || prev == "" {
		t.Fatalf("unexpected remote parse result: rs=%s jd=%s rules=%s size=%s ok=%v prev=%q", rs, jd, rules, size, ok, prev)
	}

	script, err := buildConfigureForwardScript("192.168.1.100", 514, "tcp")
	if err != nil || !strings.Contains(script, "*.* @@192.168.1.100:514") {
		t.Fatalf("unexpected forward script: err=%v script=%s", err, script)
	}
	if _, err := buildConfigureForwardScript("bad host; rm -rf /", 514, "tcp"); err == nil {
		t.Fatalf("expected invalid target host to be rejected")
	}
}

func TestAISelectedLogsAnalysisOfflineAndLLM(t *testing.T) {
	tmpDir := t.TempDir()
	store, err := openSQLStore(filepath.Join(tmpDir, "ailogs.db"))
	if err != nil {
		t.Fatalf("openSQLStore failed: %v", err)
	}
	defer store.Close()

	id1, _ := store.InsertLog(ParseSyslogLine("<38>Dec 28 03:10:01 web-01 sshd[101]: Failed password for invalid user admin from 1.2.3.4 port 50000 ssh2", "10.0.0.1", "udp"))
	id2, _ := store.InsertLog(ParseSyslogLine("<10>Dec 28 03:10:05 web-01 kernel: Out of memory: Killed process 2048 (java) total-vm:8192000kB", "10.0.0.1", "tcp"))
	id3, _ := store.InsertLog(ParseSyslogLine("<14>Dec 28 03:10:10 web-01 systemd[1]: nginx.service: Main process exited, code=exited, status=1/FAILURE", "10.0.0.1", "tcp"))

	rcv := newSyslogReceiver(store)
	srv := &LogAppServer{store: store, receiver: rcv}

	// 1. 离线模式分析所选日志
	body := fmt.Sprintf(`{"log_ids":[%d,%d,%d],"question":"分析安全攻击与宕机原因","mode":"offline"}`, id1, id2, id3)
	req := httptest.NewRequest(http.MethodPost, "/api/ai/analyze-logs", bytes.NewBufferString(body))
	rr := httptest.NewRecorder()
	srv.handleAIAnalyzeLogs(rr, req)

	var resp struct {
		OK       bool             `json:"ok"`
		Analysis AIAnalysisRecord `json:"analysis"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil || !resp.OK {
		t.Fatalf("offline AI analysis failed: %s", rr.Body.String())
	}
	if resp.Analysis.RiskLevel != "HIGH" || resp.Analysis.LogCount != 3 || len(resp.Analysis.Findings) < 2 {
		t.Fatalf("expected HIGH risk with >=2 findings (SSH + OOM), got: %+v", resp.Analysis)
	}

	// 2. Mock LLM 模式分析所选日志
	mockLLM := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"# AI 日志研判\n\n确认遭受 SSH 爆破且 Java 进程触发 OOM Killer。"}}]}`))
	}))
	defer mockLLM.Close()

	store.SaveAIConfig(AIConfig{
		Enabled:    true,
		BaseURL:    mockLLM.URL + "/v1",
		Model:      "mock-log-ai",
		APIKey:     "sk-log-test",
		TimeoutSec: 15,
	}, false)

	req2 := httptest.NewRequest(http.MethodPost, "/api/ai/analyze-logs", bytes.NewBufferString(fmt.Sprintf(`{"log_ids":[%d,%d],"mode":"llm"}`, id1, id2)))
	rr2 := httptest.NewRecorder()
	srv.handleAIAnalyzeLogs(rr2, req2)

	var resp2 struct {
		OK       bool             `json:"ok"`
		Analysis AIAnalysisRecord `json:"analysis"`
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &resp2); err != nil || !resp2.OK {
		t.Fatalf("LLM AI analysis failed: %s", rr2.Body.String())
	}
	if resp2.Analysis.Mode != "llm" || !strings.Contains(resp2.Analysis.Markdown, "OOM Killer") {
		t.Fatalf("unexpected LLM analysis: %+v", resp2.Analysis)
	}

	// 3. 验证日志导出接口（CSV / JSONL / LOG）
	expReq := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/logs/export?format=csv&ids=%d,%d", id1, id2), nil)
	expRR := httptest.NewRecorder()
	srv.handleLogsExport(expRR, expReq)
	if expRR.Code != http.StatusOK || !strings.Contains(expRR.Body.String(), "Failed password") {
		t.Fatalf("unexpected CSV export response: code=%d body=%q", expRR.Code, expRR.Body.String())
	}
}
