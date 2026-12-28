package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"
)

// ---------------------- AI 一键选择的日志分析 ----------------------

func normalizeChatEndpoint(baseURL string) string {
	u := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if u == "" {
		return ""
	}
	if strings.HasSuffix(u, "/chat/completions") {
		return u
	}
	return u + "/chat/completions"
}

func callOpenAICompatible(ctx context.Context, cfg AIConfig, systemPrompt, userPrompt string) (string, error) {
	endpoint := normalizeChatEndpoint(cfg.BaseURL)
	if endpoint == "" {
		return "", errors.New("未配置 AI 接口地址（Base URL）")
	}
	if strings.TrimSpace(cfg.Model) == "" {
		return "", errors.New("未配置 AI 模型名称")
	}
	reqBody := map[string]any{
		"model":       strings.TrimSpace(cfg.Model),
		"temperature": cfg.Temperature,
		"messages": []map[string]string{
			{"role": "system", "content": systemPrompt},
			{"role": "user", "content": userPrompt},
		},
	}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return "", err
	}
	timeout := time.Duration(cfg.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	reqCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	if key := strings.TrimSpace(cfg.APIKey); key != "" {
		httpReq.Header.Set("Authorization", "Bearer "+key)
	}

	client := &http.Client{Timeout: timeout}
	resp, err := client.Do(httpReq)
	if err != nil {
		return "", fmt.Errorf("连接 AI 服务失败: %w", err)
	}
	defer resp.Body.Close()

	respBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		msg := strings.TrimSpace(string(respBytes))
		if len(msg) > 300 {
			msg = msg[:300] + "..."
		}
		return "", fmt.Errorf("AI 服务返回 HTTP %d: %s", resp.StatusCode, msg)
	}

	var parsed struct {
		Choices []struct {
			Message struct {
				Content string `json:"content"`
			} `json:"message"`
		} `json:"choices"`
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(respBytes, &parsed); err != nil {
		return "", fmt.Errorf("解析 AI 响应失败: %w", err)
	}
	if parsed.Error != nil && parsed.Error.Message != "" {
		return "", errors.New("AI 接口错误: " + parsed.Error.Message)
	}
	if len(parsed.Choices) == 0 || strings.TrimSpace(parsed.Choices[0].Message.Content) == "" {
		return "", errors.New("AI 返回内容为空")
	}
	return strings.TrimSpace(parsed.Choices[0].Message.Content), nil
}

type logPatternRule struct {
	Category   string
	Severity   string
	Title      string
	Pattern    *regexp.Regexp
	RootCause  string
	Suggestion string
	Command    string
}

var logAnomalyRules = []logPatternRule{
	{
		Category:   "安全入侵",
		Severity:   "CRIT",
		Title:      "SSH 认证失败 / 疑似暴力破解",
		Pattern:    regexp.MustCompile(`(?i)(failed password|authentication failure|invalid user|too many authentication failures|connection closed by authenticating user)`),
		RootCause:  "存在来自外部或内网异常源 IP 的持续 SSH 口令猜测或非法用户名探测。",
		Suggestion: "核实来源 IP 合法性；立即在防火墙封禁恶意源 IP，禁用 root 密码登录，启用 pam_faillock 或 fail2ban。",
		Command:    "grep -E 'Failed password|Invalid user' /var/log/auth.log /var/log/secure 2>/dev/null | awk '{print $(NF-3)}' | sort | uniq -c | sort -nr | head -n 10",
	},
	{
		Category:   "内存故障",
		Severity:   "CRIT",
		Title:      "OOM Killer 触发进程被强杀",
		Pattern:    regexp.MustCompile(`(?i)(out of memory|oom-killer|killed process|invoked oom-killer)`),
		RootCause:  "系统物理内存及 Swap 耗尽，内核 OOM Killer 强制终止了高内存占用进程。",
		Suggestion: "排查被杀进程是否存在内存泄漏；合理配置服务 MemoryMax/JVM 堆上限，并评估扩容内存或增加 Swap。",
		Command:    "dmesg -T | grep -iE 'oom|killed process' && free -h && ps aux --sort=-%mem | head -n 15",
	},
	{
		Category:   "磁盘/存储",
		Severity:   "CRIT",
		Title:      "磁盘空间耗尽或底层 I/O 错误",
		Pattern:    regexp.MustCompile(`(?i)(no space left on device|i/o error|read-only file system|ext4-fs error|xfs_error|blk_update_request)`),
		RootCause:  "磁盘分区写满、inode 耗尽或底层块设备出现坏道/存储链路异常。",
		Suggestion: "立即检查磁盘与 inode 使用率及 SMART 健康度；切勿盲目重启，先清理无用大文件或联系硬件运维备份数据。",
		Command:    "df -h && df -i && dmesg -T | grep -iE 'i/o error|ext4|xfs|read-only' | tail -n 20",
	},
	{
		Category:   "内核异常",
		Severity:   "CRIT",
		Title:      "内核崩溃 / 程序段错误（Segfault）",
		Pattern:    regexp.MustCompile(`(?i)(kernel panic|segfault at|general protection fault|call trace|bug: unable to handle)`),
		RootCause:  "应用程序非法内存访问或内核驱动/硬件不兼容触发严重异常。",
		Suggestion: "收集完整 Call Trace 与核心转储文件，核对近期内核或业务版本变更，必要时回退版本。",
		Command:    "journalctl -k -p err -n 50 --no-pager",
	},
	{
		Category:   "服务稳定性",
		Severity:   "WARN",
		Title:      "Systemd 服务异常退出或反复重启",
		Pattern:    regexp.MustCompile(`(?i)(entered failed state|failed with result|main process exited|start request repeated too quickly|terminated unexpectedly)`),
		RootCause:  "目标守护进程配置错误、依赖不可达或运行期崩溃导致 systemd 判定失败。",
		Suggestion: "查看对应单元完整日志定位退出码与依赖状态，修复配置或资源限制后重新启动。",
		Command:    "systemctl --failed && journalctl -u <service_name> -n 100 --no-pager",
	},
	{
		Category:   "权限与审计",
		Severity:   "WARN",
		Title:      "特权提权 / sudo 或账号安全变更",
		Pattern:    regexp.MustCompile(`(?i)(sudo:|useradd|usermod|userdel|passwd|session opened for user root|not in sudoers)`),
		RootCause:  "记录到 root 会话开启、sudo 提权或账号属性修改行为。",
		Suggestion: "与变更工单核对操作人、来源 IP 与时间窗口；若为非授权操作请立即冻结账号并展开溯源审计。",
		Command:    "last -n 20 && grep -E 'sudo:|useradd|usermod' /var/log/auth.log /var/log/secure 2>/dev/null | tail -n 30",
	},
	{
		Category:   "网络异常",
		Severity:   "WARN",
		Title:      "网络连接超时 / 拒绝或链路丢包",
		Pattern:    regexp.MustCompile(`(?i)(connection refused|connection timed out|network is unreachable|link is down|nf_conntrack: table full|broken pipe)`),
		RootCause:  "上游服务不可达、防火墙拦截、网卡链路闪断或 conntrack 连接跟踪表溢出。",
		Suggestion: "检查目标端口连通性、网卡状态及内核 conntrack 使用率，排查防火墙或负载均衡策略。",
		Command:    "ss -tunap | head -n 30 && ip -s link && sysctl net.netfilter.nf_conntrack_count net.netfilter.nf_conntrack_max 2>/dev/null",
	},
}

// AnalyzeSelectedLogsOffline 使用内置离线专家引擎对所选日志进行聚合分析。
func AnalyzeSelectedLogsOffline(logs []LogEntry, question string) AIAnalysisRecord {
	start := time.Now()
	ids := make([]int64, 0, len(logs))
	hostSet := map[string]int{}
	sevCount := map[string]int{}
	critSevCnt, warnSevCnt := 0, 0
	var firstTime, lastTime string

	for i, l := range logs {
		ids = append(ids, l.ID)
		h := l.Hostname
		if h == "" {
			h = l.SourceIP
		}
		if h == "" {
			h = "unknown"
		}
		hostSet[h]++
		sevCount[l.SevName]++
		if l.Severity <= 3 {
			critSevCnt++
		} else if l.Severity == 4 {
			warnSevCnt++
		}
		t := l.ReceivedAt
		if t == "" {
			t = l.LogTime
		}
		if i == 0 || (t != "" && t < firstTime) {
			firstTime = t
		}
		if i == 0 || (t != "" && t > lastTime) {
			lastTime = t
		}
	}

	var findings []LogFinding
	for _, rule := range logAnomalyRules {
		var matchedSamples []string
		matchCount := 0
		for _, l := range logs {
			text := l.AppName + " " + l.Message + " " + l.Raw
			if rule.Pattern.MatchString(text) {
				matchCount++
				if len(matchedSamples) < 3 {
					sample := strings.TrimSpace(l.Message)
					if len([]rune(sample)) > 110 {
						sample = string([]rune(sample)[:110]) + "..."
					}
					matchedSamples = append(matchedSamples, fmt.Sprintf("[#%d %s] %s", l.ID, l.Hostname, sample))
				}
			}
		}
		if matchCount > 0 {
			findings = append(findings, LogFinding{
				Category:   rule.Category,
				Severity:   rule.Severity,
				Count:      matchCount,
				Title:      rule.Title,
				Detail:     fmt.Sprintf("命中 %d 条日志；示例：%s", matchCount, strings.Join(matchedSamples, " | ")),
				RootCause:  rule.RootCause,
				Suggestion: rule.Suggestion,
				Command:    rule.Command,
			})
		}
	}

	// 若存在 severity <= 3 的错误日志但未命中特定规则，也归类为通用错误项
	if len(findings) == 0 && critSevCnt > 0 {
		findings = append(findings, LogFinding{
			Category:   "系统报错",
			Severity:   "WARN",
			Count:      critSevCnt,
			Title:      "检测到高等级错误日志（EMERG/ALERT/CRIT/ERR）",
			Detail:     fmt.Sprintf("所选日志中包含 %d 条 ERR 及以上严重级别记录。", critSevCnt),
			RootCause:  "系统组件或业务进程运行期抛出错误事件。",
			Suggestion: "结合错误上下文与对应应用日志定位具体异常堆栈，并确认是否影响业务可用性。",
			Command:    "journalctl -p err -n 50 --no-pager",
		})
	}

	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity != findings[j].Severity {
			return findings[i].Severity == "CRIT"
		}
		return findings[i].Count > findings[j].Count
	})

	riskLevel := "NORMAL"
	hasCritFinding := false
	for _, f := range findings {
		if f.Severity == "CRIT" {
			hasCritFinding = true
		}
	}
	switch {
	case hasCritFinding || critSevCnt >= 3:
		riskLevel = "HIGH"
	case len(findings) > 0 || critSevCnt > 0 || warnSevCnt >= 3:
		riskLevel = "MEDIUM"
	case warnSevCnt > 0:
		riskLevel = "LOW"
	}

	var hosts []string
	for h, c := range hostSet {
		hosts = append(hosts, fmt.Sprintf("%s(%d条)", h, c))
	}
	sort.Strings(hosts)

	var summary string
	if len(findings) == 0 {
		summary = fmt.Sprintf("共分析所选 %d 条日志（涉及主机：%s，时间范围：%s ~ %s），未发现显著安全入侵或高危故障特征，整体状态正常。",
			len(logs), strings.Join(hosts, "、"), firstTime, lastTime)
	} else {
		var titles []string
		for _, f := range findings {
			titles = append(titles, fmt.Sprintf("%s(%d条)", f.Title, f.Count))
		}
		summary = fmt.Sprintf("共分析所选 %d 条日志（涉及主机：%s，ERR及以上 %d 条，WARN %d 条），识别出 %d 类重点异常：%s。建议优先处理 CRIT 级异常并按下方命令开展排查。",
			len(logs), strings.Join(hosts, "、"), critSevCnt, warnSevCnt, len(findings), strings.Join(titles, "；"))
	}

	rec := AIAnalysisRecord{
		ID:         newID("la_"),
		CreatedAt:  time.Now().Format("2006-01-02 15:04:05"),
		LogCount:   len(logs),
		LogIDs:     ids,
		Question:   strings.TrimSpace(question),
		Mode:       "offline",
		Model:      "离线智能日志专家引擎",
		RiskLevel:  riskLevel,
		Summary:    summary,
		Findings:   findings,
		DurationMs: time.Since(start).Milliseconds(),
	}
	rec.Markdown = buildLogAnalysisMarkdown(rec, logs)
	return rec
}

func buildLogAnalysisMarkdown(rec AIAnalysisRecord, logs []LogEntry) string {
	var b strings.Builder
	b.WriteString("# AI 智能日志分析报告\n\n")
	b.WriteString(fmt.Sprintf("- **分析时间**：%s\n", rec.CreatedAt))
	b.WriteString(fmt.Sprintf("- **分析引擎**：%s（%s）\n", rec.Model, rec.Mode))
	b.WriteString(fmt.Sprintf("- **所选日志数**：%d 条\n", rec.LogCount))
	b.WriteString(fmt.Sprintf("- **综合风险评级**：%s\n", rec.RiskLevel))
	if rec.Question != "" {
		b.WriteString(fmt.Sprintf("- **指定分析关注点**：%s\n", rec.Question))
	}
	b.WriteString("\n## 一、核心结论摘要\n\n")
	b.WriteString(rec.Summary + "\n\n")
	b.WriteString("## 二、异常归因与处置建议\n\n")
	if len(rec.Findings) == 0 {
		b.WriteString("所选日志未命中已知高危异常规则，建议结合业务监控确认无隐性超时或慢请求。\n\n")
	} else {
		for i, f := range rec.Findings {
			b.WriteString(fmt.Sprintf("### %d. [%s] %s · %s（命中 %d 条）\n\n", i+1, f.Severity, f.Category, f.Title, f.Count))
			b.WriteString(fmt.Sprintf("- **现象摘要**：%s\n", f.Detail))
			b.WriteString(fmt.Sprintf("- **根因分析**：%s\n", f.RootCause))
			b.WriteString(fmt.Sprintf("- **处置建议**：%s\n", f.Suggestion))
			if f.Command != "" {
				b.WriteString(fmt.Sprintf("- **排查命令**：\n```bash\n%s\n```\n", f.Command))
			}
			b.WriteString("\n")
		}
	}
	b.WriteString("## 三、分析日志样本（最多展示前 20 条）\n\n```text\n")
	lim := len(logs)
	if lim > 20 {
		lim = 20
	}
	for i := 0; i < lim; i++ {
		l := logs[i]
		b.WriteString(fmt.Sprintf("#%d [%s] [%s] %s %s: %s\n", l.ID, l.ReceivedAt, l.SevName, l.Hostname, l.AppName, l.Message))
	}
	b.WriteString("```\n")
	return b.String()
}

func buildLLMLogPrompt(logs []LogEntry, base AIAnalysisRecord, question, extraPrompt string) (string, string) {
	systemPrompt := `你是资深 Linux 运维与安全日志分析专家（SOC/AIOps）。
请对用户勾选的 Syslog 日志进行深度关联分析，按以下结构用中文 Markdown 输出：
1. 总体风险评级与一句话结论；
2. 关键异常事件时间线与根因分析（区分安全事件与系统/服务故障）；
3. 针对性的排查步骤、可直接执行的 Linux 排查/修复命令；
4. 长期预防与监控建议。`
	if strings.TrimSpace(extraPrompt) != "" {
		systemPrompt += "\n补充要求：" + strings.TrimSpace(extraPrompt)
	}

	var u bytes.Buffer
	if strings.TrimSpace(question) != "" {
		u.WriteString("用户重点关注问题：" + strings.TrimSpace(question) + "\n\n")
	}
	u.WriteString(fmt.Sprintf("初步统计：%s\n\n以下是用户选择的 %d 条日志明细：\n", base.Summary, len(logs)))
	lim := len(logs)
	if lim > 120 {
		lim = 120
	}
	for i := 0; i < lim; i++ {
		l := logs[i]
		u.WriteString(fmt.Sprintf("#%d | time=%s | src=%s | host=%s | sev=%s | app=%s | msg=%s\n",
			l.ID, l.ReceivedAt, l.SourceIP, l.Hostname, l.SevName, l.AppName, l.Message))
	}
	if len(logs) > lim {
		u.WriteString(fmt.Sprintf("\n（为控制上下文长度，仅展示前 %d 条，共选择 %d 条）\n", lim, len(logs)))
	}
	return systemPrompt, u.String()
}
