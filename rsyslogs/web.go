package main

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

type LogAppServer struct {
	store    *SQLStore
	receiver *SyslogReceiver
	webFS    fs.FS
	onQuit   func()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *LogAppServer) newMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/state", s.handleState)

	// 本地 Rsyslog 514 服务管理
	mux.HandleFunc("/api/service/start", s.handleServiceStart)
	mux.HandleFunc("/api/service/stop", s.handleServiceStop)
	mux.HandleFunc("/api/service/restart", s.handleServiceRestart)
	mux.HandleFunc("/api/service/test-send", s.handleServiceTestSend)

	// 日志查询、保存、导出、归档与清理
	mux.HandleFunc("/api/logs", s.handleLogs)
	mux.HandleFunc("/api/logs/export", s.handleLogsExport)
	mux.HandleFunc("/api/logs/purge", s.handleLogsPurge)
	mux.HandleFunc("/api/logs/archives", s.handleArchives)
	mux.HandleFunc("/api/logs/archives/download", s.handleArchiveDownload)

	// 远端采集：主机管理 + rsyslog 状态采集 + 转发下发 + 远端日志拉取
	mux.HandleFunc("/api/hosts", s.handleHosts)
	mux.HandleFunc("/api/hosts/test", s.handleHostTest)
	mux.HandleFunc("/api/hosts/import", s.handleHostsImport)
	mux.HandleFunc("/api/remote/inspect", s.handleRemoteInspect)
	mux.HandleFunc("/api/remote/configure-forward", s.handleRemoteConfigureForward)
	mux.HandleFunc("/api/remote/pull", s.handleRemotePull)

	// AI 一键选择的日志分析
	mux.HandleFunc("/api/ai/config", s.handleAIConfig)
	mux.HandleFunc("/api/ai/test", s.handleAITest)
	mux.HandleFunc("/api/ai/analyze-logs", s.handleAIAnalyzeLogs)
	mux.HandleFunc("/api/ai/analyses", s.handleAIAnalyses)

	// 系统配置与备份
	mux.HandleFunc("/api/settings", s.handleSettings)
	mux.HandleFunc("/api/db/backup", s.handleDBBackup)
	mux.HandleFunc("/api/shutdown", s.handleShutdown)

	// 前端静态资源
	mux.HandleFunc("/", s.handleIndex)
	return mux
}

func (s *LogAppServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/")
	if p == "" {
		p = "index.html"
	}
	data, err := fs.ReadFile(s.webFS, p)
	if err != nil {
		data, err = fs.ReadFile(s.webFS, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		p = "index.html"
	}
	switch {
	case strings.HasSuffix(p, ".html"):
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
	case strings.HasSuffix(p, ".png"):
		w.Header().Set("Content-Type", "image/png")
	case strings.HasSuffix(p, ".ico"):
		w.Header().Set("Content-Type", "image/x-icon")
	case strings.HasSuffix(p, ".js"):
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
	case strings.HasSuffix(p, ".css"):
		w.Header().Set("Content-Type", "text/css; charset=utf-8")
	}
	_, _ = w.Write(data)
}

func (s *LogAppServer) handleState(w http.ResponseWriter, r *http.Request) {
	hosts, _ := s.store.ListHosts()
	safeHosts := make([]SafeHost, 0, len(hosts))
	for _, h := range hosts {
		safeHosts = append(safeHosts, toSafeHost(h))
	}
	remoteChecks, _ := s.store.ListRemoteChecks(50)
	aiAnalyses, _ := s.store.ListAIAnalyses(20)
	dHosts, dApps, dIPs := s.store.DistinctFacets()

	writeJSON(w, http.StatusOK, map[string]any{
		"service_status": s.receiver.Status(),
		"syslog_config":  s.store.GetSyslogConfig(),
		"ai_config":      s.store.GetSafeAIConfig(),
		"stats":          s.store.GetLogStats(),
		"facets": map[string]any{
			"hosts": dHosts,
			"apps":  dApps,
			"ips":   dIPs,
		},
		"hosts":         safeHosts,
		"remote_checks": remoteChecks,
		"ai_analyses":   aiAnalyses,
		"storage_info": map[string]string{
			"engine":     "SQLite (WAL)",
			"db_path":    s.store.dbPath,
			"cipher":     "AES-256-GCM",
			"key_source": s.store.crypto.keySrc,
		},
	})
}

// ---------------------- 本地 514 服务接口 ----------------------

func (s *LogAppServer) handleServiceStart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	cfg := s.store.GetSyslogConfig()
	err := s.receiver.Start(cfg)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "service_status": s.receiver.Status()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service_status": s.receiver.Status()})
}

func (s *LogAppServer) handleServiceStop(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	s.receiver.Stop()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service_status": s.receiver.Status()})
}

func (s *LogAppServer) handleServiceRestart(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	cfg := s.store.GetSyslogConfig()
	if err := s.receiver.Start(cfg); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "service_status": s.receiver.Status()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service_status": s.receiver.Status()})
}

func (s *LogAppServer) handleServiceTestSend(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		Protocol string `json:"protocol"`
		Message  string `json:"message"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	if err := s.receiver.SendTestSyslog(req.Protocol, req.Message); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	// 等待极短时间确保监听协程落库
	time.Sleep(80 * time.Millisecond)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service_status": s.receiver.Status()})
}

// ---------------------- 日志检索、保存、导出与归档 ----------------------

func parseLogFilterFromQuery(r *http.Request) LogFilter {
	q := r.URL.Query()
	sev := -1
	if v := q.Get("severity"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			sev = n
		}
	}
	maxSev := -1
	if v := q.Get("max_sev"); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			maxSev = n
		}
	}
	page, _ := strconv.Atoi(q.Get("page"))
	pageSize, _ := strconv.Atoi(q.Get("page_size"))
	return LogFilter{
		Query:    q.Get("q"),
		SourceIP: q.Get("source_ip"),
		Hostname: q.Get("hostname"),
		AppName:  q.Get("app_name"),
		Protocol: q.Get("protocol"),
		Severity: sev,
		MaxSev:   maxSev,
		FromTime: q.Get("from_time"),
		ToTime:   q.Get("to_time"),
		Page:     page,
		PageSize: pageSize,
	}
}

func (s *LogAppServer) handleLogs(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		f := parseLogFilterFromQuery(r)
		items, total, err := s.store.QueryLogs(f)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        true,
			"items":     items,
			"total":     total,
			"page":      max(1, f.Page),
			"page_size": max(1, f.PageSize),
		})
	case http.MethodDelete:
		var req struct {
			IDs []int64 `json:"ids"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数格式错误"})
			return
		}
		n, err := s.store.DeleteLogsByIDs(req.IDs)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": n})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
	}
}

func (s *LogAppServer) handleLogsExport(w http.ResponseWriter, r *http.Request) {
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "log"
	}
	var entries []LogEntry
	if idsParam := strings.TrimSpace(r.URL.Query().Get("ids")); idsParam != "" {
		var ids []int64
		for _, part := range strings.Split(idsParam, ",") {
			if n, err := strconv.ParseInt(strings.TrimSpace(part), 10, 64); err == nil && n > 0 {
				ids = append(ids, n)
			}
		}
		entries, _ = s.store.GetLogsByIDs(ids)
	} else {
		f := parseLogFilterFromQuery(r)
		f.Page = 1
		f.PageSize = 5000
		entries, _, _ = s.store.QueryLogs(f)
	}

	ts := time.Now().Format("20060102-150405")
	switch format {
	case "csv":
		var buf bytes.Buffer
		buf.WriteString("\ufeff")
		cw := csv.NewWriter(&buf)
		_ = cw.Write([]string{"ID", "接收时间", "日志时间", "来源IP", "主机名", "协议", "级别", "设备(Facility)", "应用名", "PID", "日志内容"})
		for _, e := range entries {
			_ = cw.Write([]string{
				strconv.FormatInt(e.ID, 10), e.ReceivedAt, e.LogTime, e.SourceIP, e.Hostname,
				e.Protocol, e.SevName, e.FacName, e.AppName, e.PID, e.Message,
			})
		}
		cw.Flush()
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ailogs-%s.csv"`, ts))
		_, _ = w.Write(buf.Bytes())
	case "jsonl":
		var buf bytes.Buffer
		for _, e := range entries {
			b, _ := json.Marshal(e)
			buf.Write(b)
			buf.WriteByte('\n')
		}
		w.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ailogs-%s.jsonl"`, ts))
		_, _ = w.Write(buf.Bytes())
	default:
		var buf bytes.Buffer
		for _, e := range entries {
			buf.WriteString(fmt.Sprintf("[%s] [%s] [%s] %s (%s) %s: %s\n",
				e.ReceivedAt, e.Protocol, e.SevName, e.Hostname, e.SourceIP, e.AppName, e.Message))
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="ailogs-%s.log"`, ts))
		_, _ = w.Write(buf.Bytes())
	}
}

func (s *LogAppServer) handleLogsPurge(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		OlderThanDays int `json:"older_than_days"`
		MaxKeep       int `json:"max_keep"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	if req.OlderThanDays <= 0 && req.MaxKeep <= 0 {
		cfg := s.store.GetSyslogConfig()
		req.OlderThanDays = cfg.RetentionDays
		req.MaxKeep = cfg.MaxLogs
	}
	n, err := s.store.PurgeLogs(req.OlderThanDays, req.MaxKeep)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": n})
}

func (s *LogAppServer) handleArchives(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetSyslogConfig()
	type archFile struct {
		Name    string `json:"name"`
		Size    int64  `json:"size"`
		ModTime string `json:"mod_time"`
	}
	list := []archFile{}
	if entries, err := os.ReadDir(cfg.ArchiveDir); err == nil {
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".log") {
				continue
			}
			if info, err := e.Info(); err == nil {
				list = append(list, archFile{
					Name:    e.Name(),
					Size:    info.Size(),
					ModTime: info.ModTime().Format("2006-01-02 15:04:05"),
				})
			}
		}
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name > list[j].Name })
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"archive_dir": cfg.ArchiveDir,
		"files":       list,
	})
}

func (s *LogAppServer) handleArchiveDownload(w http.ResponseWriter, r *http.Request) {
	name := filepath.Base(strings.TrimSpace(r.URL.Query().Get("name")))
	if name == "" || !strings.HasSuffix(name, ".log") {
		http.Error(w, "无效文件名", http.StatusBadRequest)
		return
	}
	cfg := s.store.GetSyslogConfig()
	full := filepath.Join(cfg.ArchiveDir, name)
	data, err := os.ReadFile(full)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, name))
	_, _ = w.Write(data)
}

// ---------------------- 主机管理与远端 rsyslog 采集 ----------------------

func (s *LogAppServer) handleHosts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		hosts, _ := s.store.ListHosts()
		out := make([]SafeHost, 0, len(hosts))
		for _, h := range hosts {
			out = append(out, toSafeHost(h))
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "hosts": out})
	case http.MethodPost:
		var h Host
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&h); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式错误"})
			return
		}
		h.IP = strings.TrimSpace(h.IP)
		h.Name = strings.TrimSpace(h.Name)
		if h.IP == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "IP 不能为空"})
			return
		}
		if h.Name == "" {
			h.Name = h.IP
		}
		saved, err := s.store.SaveHost(h)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "host": toSafeHost(saved)})
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少 id"})
			return
		}
		_ = s.store.DeleteHost(id)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
	}
}

func (s *LogAppServer) handleHostTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		HostID string `json:"host_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数错误"})
		return
	}
	h, err := s.store.GetHost(req.HostID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "主机不存在"})
		return
	}
	var jump *Host
	if h.JumpID != "" {
		if j, err := s.store.GetHost(h.JumpID); err == nil {
			jump = &j
		}
	}
	cfg := s.store.GetSyslogConfig()
	start := time.Now()
	out, stderr, err := runSSHCommand(h, jump, time.Duration(cfg.SSHTimeoutSec)*time.Second, "hostname && uname -sr")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error() + " " + strings.TrimSpace(stderr)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"output":      strings.TrimSpace(out),
		"duration_ms": time.Since(start).Milliseconds(),
	})
}

func (s *LogAppServer) handleHostsImport(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		CSV string `json:"csv"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "格式错误"})
		return
	}
	hosts, err := parseHostsCSV(req.CSV)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "CSV 解析失败: " + err.Error()})
		return
	}
	existing, _ := s.store.ListHosts()
	seen := map[string]bool{}
	for _, h := range existing {
		seen[fmt.Sprintf("%s:%d", h.IP, h.Port)] = true
	}
	added, skipped := 0, 0
	for _, h := range hosts {
		key := fmt.Sprintf("%s:%d", h.IP, h.Port)
		if seen[key] {
			skipped++
			continue
		}
		if _, err := s.store.SaveHost(h); err == nil {
			seen[key] = true
			added++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "added": added, "skipped": skipped})
}

func (s *LogAppServer) handleRemoteInspect(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		HostIDs []string `json:"host_ids"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)

	allHosts, _ := s.store.ListHosts()
	hostMap := map[string]Host{}
	for _, h := range allHosts {
		hostMap[h.ID] = h
	}
	var targets []Host
	if len(req.HostIDs) == 0 {
		targets = allHosts
	} else {
		for _, id := range req.HostIDs {
			if h, ok := hostMap[id]; ok {
				targets = append(targets, h)
			}
		}
	}
	if len(targets) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "请先在「远端主机」中添加目标 Linux 主机"})
		return
	}

	cfg := s.store.GetSyslogConfig()
	timeout := time.Duration(cfg.SSHTimeoutSec) * time.Second
	results := make([]RemoteCheckRecord, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	nowStr := time.Now().Format("2006-01-02 15:04:05")

	for i, h := range targets {
		wg.Add(1)
		go func(idx int, host Host) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			var jump *Host
			if host.JumpID != "" {
				if j, ok := hostMap[host.JumpID]; ok {
					cp := j
					jump = &cp
				}
			}
			rec := RemoteCheckRecord{
				ID:        newID("rc_"),
				CheckedAt: nowStr,
				HostID:    host.ID,
				HostName:  host.Name,
				HostIP:    host.IP,
			}
			out, stderr, err := runSSHCommand(host, jump, timeout, remoteRsyslogInspectScript)
			if err != nil {
				rec.Reachable = false
				rec.Error = strings.TrimSpace(err.Error() + " " + stderr)
			} else {
				rec.Reachable = true
				rec.RsyslogState, rec.JournaldState, rec.RemoteRules, rec.VarLogSize, rec.RecentPreview, rec.ForwardOK = ParseRemoteInspectOutput(out)
				s.store.TouchHostCollect(host.ID, nowStr)
			}
			_ = s.store.SaveRemoteCheck(rec)
			results[idx] = rec
		}(i, h)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "results": results})
}

func (s *LogAppServer) handleRemoteConfigureForward(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		HostID     string `json:"host_id"`
		TargetHost string `json:"target_host"`
		Port       int    `json:"port"`
		Protocol   string `json:"protocol"` // tcp | udp
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数错误"})
		return
	}
	h, err := s.store.GetHost(req.HostID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "主机不存在"})
		return
	}
	script, err := buildConfigureForwardScript(req.TargetHost, req.Port, req.Protocol)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	var jump *Host
	if h.JumpID != "" {
		if j, err := s.store.GetHost(h.JumpID); err == nil {
			jump = &j
		}
	}
	cfg := s.store.GetSyslogConfig()
	out, stderr, err := runSSHCommand(h, jump, time.Duration(cfg.SSHTimeoutSec)*time.Second, script)
	if err != nil {
		msg := strings.TrimSpace(stderr)
		if strings.Contains(msg, "NEED_SUDO") {
			msg = "目标主机当前账号无免密 sudo 权限，无法写入 /etc/rsyslog.d/99-ailogs-forward.conf"
		} else if msg == "" {
			msg = err.Error()
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": msg, "output": strings.TrimSpace(out)})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": strings.TrimSpace(out)})
}

func (s *LogAppServer) handleRemotePull(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		HostID string `json:"host_id"`
		Source string `json:"source"` // syslog | auth | journal-err | kern
		Lines  int    `json:"lines"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数错误"})
		return
	}
	h, err := s.store.GetHost(req.HostID)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "主机不存在"})
		return
	}
	var jump *Host
	if h.JumpID != "" {
		if j, err := s.store.GetHost(h.JumpID); err == nil {
			jump = &j
		}
	}
	cfg := s.store.GetSyslogConfig()
	script := buildPullLogsScript(req.Source, req.Lines)
	out, stderr, err := runSSHCommand(h, jump, time.Duration(cfg.SSHTimeoutSec)*time.Second, script)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": strings.TrimSpace(err.Error() + " " + stderr)})
		return
	}
	var entries []LogEntry
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		e := ParseSyslogLine(line, h.IP, "ssh-pull")
		if e.Hostname == "" || e.Hostname == h.IP {
			e.Hostname = h.Name
		}
		entries = append(entries, e)
	}
	inserted, err := s.store.InsertLogsBatch(entries)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	for _, e := range entries {
		s.receiver.archiveEntry(e)
	}
	s.store.TouchHostCollect(h.ID, time.Now().Format("2006-01-02 15:04:05"))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pulled": inserted})
}

// ---------------------- AI 一键选择的日志分析接口 ----------------------

func (s *LogAppServer) handleAIConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.store.GetSafeAIConfig())
	case http.MethodPost:
		var req struct {
			Enabled     bool    `json:"enabled"`
			BaseURL     string  `json:"base_url"`
			Model       string  `json:"model"`
			APIKey      string  `json:"api_key"`
			ClearAPIKey bool    `json:"clear_api_key"`
			TimeoutSec  int     `json:"timeout_sec"`
			Temperature float64 `json:"temperature"`
			ExtraPrompt string  `json:"extra_prompt"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "格式错误"})
			return
		}
		s.store.SaveAIConfig(AIConfig{
			Enabled:     req.Enabled,
			BaseURL:     strings.TrimSpace(req.BaseURL),
			Model:       strings.TrimSpace(req.Model),
			APIKey:      strings.TrimSpace(req.APIKey),
			TimeoutSec:  req.TimeoutSec,
			Temperature: req.Temperature,
			ExtraPrompt: strings.TrimSpace(req.ExtraPrompt),
		}, req.ClearAPIKey)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ai_config": s.store.GetSafeAIConfig()})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
	}
}

func (s *LogAppServer) handleAITest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	cfg := s.store.GetAIConfig()
	var req struct {
		BaseURL    string `json:"base_url"`
		Model      string `json:"model"`
		APIKey     string `json:"api_key"`
		TimeoutSec int    `json:"timeout_sec"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	if strings.TrimSpace(req.BaseURL) != "" {
		cfg.BaseURL = strings.TrimSpace(req.BaseURL)
	}
	if strings.TrimSpace(req.Model) != "" {
		cfg.Model = strings.TrimSpace(req.Model)
	}
	if strings.TrimSpace(req.APIKey) != "" {
		cfg.APIKey = strings.TrimSpace(req.APIKey)
	}
	if req.TimeoutSec > 0 && req.TimeoutSec <= 30 {
		cfg.TimeoutSec = req.TimeoutSec
	} else {
		cfg.TimeoutSec = 30
	}
	start := time.Now()
	reply, err := callOpenAICompatible(r.Context(), cfg, "你是连通性测试助手。", "请仅回复：OK")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reply": reply, "duration_ms": time.Since(start).Milliseconds()})
}

func (s *LogAppServer) handleAIAnalyzeLogs(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		LogIDs   []int64 `json:"log_ids"`
		Question string  `json:"question"`
		Mode     string  `json:"mode"` // auto | llm | offline
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "参数格式错误"})
		return
	}
	if len(req.LogIDs) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "请先在日志列表中勾选至少一条需要分析的日志"})
		return
	}
	if len(req.LogIDs) > 200 {
		req.LogIDs = req.LogIDs[:200]
	}
	logs, err := s.store.GetLogsByIDs(req.LogIDs)
	if err != nil || len(logs) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "未找到所选日志记录"})
		return
	}

	if req.Mode == "" {
		req.Mode = "auto"
	}
	start := time.Now()
	rec := AnalyzeSelectedLogsOffline(logs, req.Question)

	aiCfg := s.store.GetAIConfig()
	useLLM := false
	switch req.Mode {
	case "llm":
		useLLM = true
	case "auto":
		useLLM = aiCfg.Enabled && strings.TrimSpace(aiCfg.BaseURL) != "" && strings.TrimSpace(aiCfg.Model) != ""
	}

	if useLLM {
		sysPrompt, userPrompt := buildLLMLogPrompt(logs, rec, req.Question, aiCfg.ExtraPrompt)
		md, err := callOpenAICompatible(r.Context(), aiCfg, sysPrompt, userPrompt)
		if err != nil {
			if req.Mode == "llm" {
				writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "调用大模型失败：" + err.Error()})
				return
			}
			rec.Summary += "（外部大模型调用失败，已自动降级离线日志专家引擎：" + err.Error() + "）"
			rec.Markdown = buildLogAnalysisMarkdown(rec, logs)
		} else {
			rec.Mode = "llm"
			rec.Model = aiCfg.Model
			rec.Markdown = md
			for _, line := range strings.Split(md, "\n") {
				t := strings.TrimSpace(strings.TrimLeft(line, "#*- "))
				if len([]rune(t)) >= 12 {
					if len([]rune(t)) > 160 {
						t = string([]rune(t)[:160]) + "..."
					}
					rec.Summary = t
					break
				}
			}
		}
	}

	rec.DurationMs = time.Since(start).Milliseconds()
	_ = s.store.SaveAIAnalysis(rec)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "analysis": rec})
}

func (s *LogAppServer) handleAIAnalyses(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.store.ListAIAnalyses(30)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "analyses": list})
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "缺少 id"})
			return
		}
		_ = s.store.DeleteAIAnalysis(id)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
	}
}

// ---------------------- 系统设置、备份与退出 ----------------------

func (s *LogAppServer) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		SyslogConfig *SyslogConfig `json:"syslog_config"`
		RestartNow   bool          `json:"restart_now"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式错误"})
		return
	}
	if req.SyslogConfig != nil {
		s.store.SaveSyslogConfig(*req.SyslogConfig)
		if req.RestartNow || s.receiver.Status().Running {
			if err := s.receiver.Start(s.store.GetSyslogConfig()); err != nil {
				writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "配置已保存，但重启 514 服务失败：" + err.Error(), "service_status": s.receiver.Status()})
				return
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "service_status": s.receiver.Status()})
}

func (s *LogAppServer) handleDBBackup(w http.ResponseWriter, r *http.Request) {
	_, _ = s.store.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	data, err := os.ReadFile(s.store.dbPath)
	if err != nil {
		http.Error(w, "读取数据库失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="ailogs.db"`)
	_, _ = w.Write(data)
}

func (s *LogAppServer) handleShutdown(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	if s.onQuit != nil {
		go func() {
			time.Sleep(150 * time.Millisecond)
			s.onQuit()
		}()
	}
}
