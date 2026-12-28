package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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

	// 2. 验证离线合规评估及修改意见生成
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
					{ID: "S04", Domain: "身份鉴别", Title: "SSH 禁止 root 登录", Level: "CRIT", Detail: "permitrootlogin=yes", Advice: "设置 PermitRootLogin no"},
					{ID: "S09", Domain: "安全审计", Title: "审计与系统日志服务", Level: "WARN", Detail: "auditd=inactive, journald=active", Advice: "systemctl enable --now auditd systemd-journald"},
					{ID: "S15", Domain: "集中管控", Title: "统一时钟同步", Level: "OK", Detail: "chronyd=active"},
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
		t.Fatalf("expected 2 non-compliant items, got %d", len(offlineReview.Items))
	}
	if offlineReview.Items[0].CheckID != "S04" || offlineReview.Items[0].Priority != "P0 紧急" {
		t.Fatalf("expected CRIT S04 sorted first with P0 priority, got %+v", offlineReview.Items[0])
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
