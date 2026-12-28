package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// ---------------------- AI 合规评估与修改意见 ----------------------

type AIConfig struct {
	Enabled     bool    `json:"enabled"`
	BaseURL     string  `json:"base_url"`
	Model       string  `json:"model"`
	APIKey      string  `json:"api_key,omitempty"`
	TimeoutSec  int     `json:"timeout_sec"`
	Temperature float64 `json:"temperature"`
	ExtraPrompt string  `json:"extra_prompt"`
}

type SafeAIConfig struct {
	Enabled      bool    `json:"enabled"`
	BaseURL      string  `json:"base_url"`
	Model        string  `json:"model"`
	HasAPIKey    bool    `json:"has_api_key"`
	APIKeyMasked string  `json:"api_key_masked"`
	TimeoutSec   int     `json:"timeout_sec"`
	Temperature  float64 `json:"temperature"`
	ExtraPrompt  string  `json:"extra_prompt"`
}

type AIAdviceItem struct {
	Priority      string `json:"priority"`
	Host          string `json:"host"`
	HostKey       string `json:"host_key"`
	CheckID       string `json:"check_id"`
	Domain        string `json:"domain"`
	Title         string `json:"title"`
	Level         string `json:"level"`
	CurrentDetail string `json:"current_detail"`
	RiskAnalysis  string `json:"risk_analysis"`
	FixSteps      string `json:"fix_steps"`
	FixCommand    string `json:"fix_command"`
	RollbackHint  string `json:"rollback_hint"`
}

type AIComplianceReview struct {
	ID           string         `json:"id"`
	CreatedAt    string         `json:"created_at"`
	RunID        string         `json:"run_id"`
	Scope        string         `json:"scope"`
	HostFilter   string         `json:"host_filter"`
	DomainFilter string         `json:"domain_filter"`
	Mode         string         `json:"mode"`  // llm | offline
	Model        string         `json:"model"` // 模型名或 离线等保三级专家引擎
	RiskLevel    string         `json:"risk_level"`
	Summary      string         `json:"summary"`
	Items        []AIAdviceItem `json:"items"`
	Markdown     string         `json:"markdown"`
	DurationMs   int64          `json:"duration_ms"`
}

func defaultAIConfig() AIConfig {
	return AIConfig{
		Enabled:     false,
		BaseURL:     "http://127.0.0.1:11434/v1",
		Model:       "qwen2.5:7b",
		TimeoutSec:  90,
		Temperature: 0.2,
	}
}

func maskAPIKey(k string) string {
	k = strings.TrimSpace(k)
	if k == "" {
		return ""
	}
	if len(k) <= 8 {
		return "****"
	}
	return k[:4] + "****" + k[len(k)-4:]
}

func (s *SQLStore) GetAIConfig() AIConfig {
	cfg := defaultAIConfig()
	raw := s.getSetting("ai_config")
	if raw == "" {
		return cfg
	}
	_ = json.Unmarshal([]byte(raw), &cfg)
	if cfg.APIKey != "" {
		cfg.APIKey = s.crypto.Decrypt(cfg.APIKey)
	}
	if cfg.TimeoutSec <= 0 {
		cfg.TimeoutSec = 90
	}
	if cfg.Temperature < 0 || cfg.Temperature > 2 {
		cfg.Temperature = 0.2
	}
	return cfg
}

func (s *SQLStore) GetSafeAIConfig() SafeAIConfig {
	cfg := s.GetAIConfig()
	return SafeAIConfig{
		Enabled:      cfg.Enabled,
		BaseURL:      cfg.BaseURL,
		Model:        cfg.Model,
		HasAPIKey:    strings.TrimSpace(cfg.APIKey) != "",
		APIKeyMasked: maskAPIKey(cfg.APIKey),
		TimeoutSec:   cfg.TimeoutSec,
		Temperature:  cfg.Temperature,
		ExtraPrompt:  cfg.ExtraPrompt,
	}
}

func (s *SQLStore) SaveAIConfig(in AIConfig, clearKey bool) {
	old := s.GetAIConfig()
	if clearKey {
		in.APIKey = ""
	} else if strings.TrimSpace(in.APIKey) == "" {
		in.APIKey = old.APIKey
	}
	if in.TimeoutSec <= 0 {
		in.TimeoutSec = 90
	}
	if in.Temperature < 0 || in.Temperature > 2 {
		in.Temperature = 0.2
	}
	stored := in
	if stored.APIKey != "" {
		stored.APIKey = s.crypto.Encrypt(stored.APIKey)
	}
	b, _ := json.Marshal(stored)
	s.SetSetting("ai_config", string(b))
}

func (s *SQLStore) SaveAIReview(rec AIComplianceReview) error {
	if rec.ID == "" {
		rec.ID = newID("ai_")
	}
	if rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
	}
	itemsJSON, _ := json.Marshal(rec.Items)
	_, err := s.db.Exec(`INSERT INTO ai_reviews (id, created_at, run_id, scope, host_filter, domain_filter, mode, model, risk_level, summary, items_json, markdown, duration_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			summary=excluded.summary, risk_level=excluded.risk_level, items_json=excluded.items_json, markdown=excluded.markdown`,
		rec.ID, rec.CreatedAt, rec.RunID, rec.Scope, rec.HostFilter, rec.DomainFilter,
		rec.Mode, rec.Model, rec.RiskLevel, rec.Summary, string(itemsJSON), rec.Markdown, rec.DurationMs)
	if err != nil {
		return err
	}
	// 仅保留最近 50 条 AI 评估记录
	_, _ = s.db.Exec(`DELETE FROM ai_reviews WHERE id NOT IN (SELECT id FROM ai_reviews ORDER BY created_at DESC LIMIT 50)`)
	return nil
}

func (s *SQLStore) ListAIReviews(limit int) ([]AIComplianceReview, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT id, created_at, run_id, scope, host_filter, domain_filter, mode, model, risk_level, summary, items_json, markdown, duration_ms
		FROM ai_reviews ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AIComplianceReview{}
	for rows.Next() {
		var r AIComplianceReview
		var itemsStr string
		if err := rows.Scan(&r.ID, &r.CreatedAt, &r.RunID, &r.Scope, &r.HostFilter, &r.DomainFilter,
			&r.Mode, &r.Model, &r.RiskLevel, &r.Summary, &itemsStr, &r.Markdown, &r.DurationMs); err != nil {
			continue
		}
		_ = json.Unmarshal([]byte(itemsStr), &r.Items)
		if r.Items == nil {
			r.Items = []AIAdviceItem{}
		}
		out = append(out, r)
	}
	return out, nil
}

func (s *SQLStore) DeleteAIReview(id string) error {
	_, err := s.db.Exec(`DELETE FROM ai_reviews WHERE id = ?`, id)
	return err
}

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

type complianceKnowledge struct {
	RiskAnalysis string
	FixSteps     string
	FixCommand   string
	RollbackHint string
}

var complianceKnowledgeBase = map[string]complianceKnowledge{
	"S01": {
		RiskAnalysis: "存在空口令账号违反等保三级「身份鉴别」核心条款，攻击者可直接免密登录系统获取控制权。",
		FixSteps:     "1. 核对空口令账号是否为业务必需；2. 对非必要账号立即锁定密码；3. 对保留账号强制设置高强度复杂口令。",
		FixCommand:   "passwd -l <username>   # 或 passwd <username> 设置强口令",
		RollbackHint: "如需恢复账号登录，可执行 passwd -u <username> 解锁。",
	},
	"S02": {
		RiskAnalysis: "系统内置账号具备可登录 Shell 会扩大攻击面，一旦凭据泄露或提权可能被滥用（sysadmin 已按规则豁免）。",
		FixSteps:     "1. 确认这些内置账号无交互式登录或定时脚本依赖；2. 将其登录 Shell 修改为 /sbin/nologin；3. 复核 /etc/passwd。",
		FixCommand:   "usermod -s /sbin/nologin <username>",
		RollbackHint: "如遇依赖服务异常，可用 usermod -s /bin/bash <username> 恢复原 Shell。",
	},
	"S03": {
		RiskAnalysis: "存在除 root 外的 UID=0 超级特权账号，违反等保三级最小权限与三权分立原则，难以审计溯源。",
		FixSteps:     "1. 排查 UID=0 非 root 账号来源及用途；2. 停用或删除非法账号，或改为普通 UID 并通过 sudo 精细授权。",
		FixCommand:   "usermod -L <username> && chage -E 0 <username>",
		RollbackHint: "操作前请备份 /etc/passwd 与 /etc/shadow，必要时按备份还原。",
	},
	"S03B": {
		RiskAnalysis: "关键系统凭据或授权文件权限过宽（如 /etc/shadow、/etc/sudoers），可能导致非特权用户读取哈希或篡改提权配置。",
		FixSteps:     "1. 立即收紧关键文件权限至最小必要范围；2. 使用 ls -l 核验属主与权限位。",
		FixCommand:   "chmod 644 /etc/passwd && chmod 600 /etc/shadow && chmod 440 /etc/sudoers",
		RollbackHint: "记录修改前 stat 输出，如需回退按原权限位 chmod 还原。",
	},
	"S03C": {
		RiskAnalysis: "除默认运维账号 sysadmin 外存在宽泛 NOPASSWD/ALL sudo 规则，容易引发越权提权风险。",
		FixSteps:     "1. 使用 visudo 审查 /etc/sudoers 及 /etc/sudoers.d/ 下的自定义规则；2. 将 ALL 细化为具体命令路径并取消不必要免密。",
		FixCommand:   "visudo -c && grep -rn 'NOPASSWD' /etc/sudoers /etc/sudoers.d/",
		RollbackHint: "修改前备份 /etc/sudoers.d/ 对应文件，务必通过 visudo -c 校验语法防止锁定 sudo。",
	},
	"S03D": {
		RiskAnalysis: "默认 umask 过于宽松会导致新建文件/目录默认对同组或其他用户可读，存在敏感配置泄露风险。",
		FixSteps:     "1. 修改 /etc/login.defs 中 UMASK 为 027；2. 同步在 /etc/profile 检查 umask 设置；3. 评估是否影响共享目录应用。",
		FixCommand:   "sed -i 's/^UMASK.*/UMASK 027/' /etc/login.defs",
		RollbackHint: "若应用出现新文件权限不足，可按需改回 UMASK 022 并调整目录 ACL。",
	},
	"S04": {
		RiskAnalysis: "允许 root 直接通过 SSH 远程登录极易成为暴力破解重点目标，违反等保三级身份鉴别要求。",
		FixSteps:     "1. 确认已存在可用普通运维账号且具备 sudo 权限；2. 在 /etc/ssh/sshd_config 设置 PermitRootLogin no 或 prohibit-password；3. 使用 sshd -t 校验后重载服务，保留当前会话验证新连接。",
		FixCommand:   "sed -i 's/^#*PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd",
		RollbackHint: "保留原 SSH 会话窗口，如新连接失败立即还原 /etc/ssh/sshd_config 备份并 reload sshd。",
	},
	"S05": {
		RiskAnalysis: "SSH 允许空密码登录属于严重高危配置，可导致未授权直接登入主机。",
		FixSteps:     "1. 在 /etc/ssh/sshd_config 强制设置 PermitEmptyPasswords no；2. 校验配置并平滑重载 sshd。",
		FixCommand:   "sed -i 's/^#*PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd",
		RollbackHint: "该项无回退必要；如配置语法异常请回退备份的 /etc/ssh/sshd_config。",
	},
	"S06": {
		RiskAnalysis: "未配置 SSH 空闲会话超时，运维终端长时间无人值守可能被旁路接管，不符合等保三级登录连接超时要求。",
		FixSteps:     "1. 在 /etc/ssh/sshd_config 配置 ClientAliveInterval 300 与 ClientAliveCountMax 2；2. sshd -t 验证后重载 sshd。",
		FixCommand:   "(grep -q '^ClientAliveInterval' /etc/ssh/sshd_config && sed -i 's/^ClientAliveInterval.*/ClientAliveInterval 300/' /etc/ssh/sshd_config || echo 'ClientAliveInterval 300' >> /etc/ssh/sshd_config) && (grep -q '^ClientAliveCountMax' /etc/ssh/sshd_config && sed -i 's/^ClientAliveCountMax.*/ClientAliveCountMax 2/' /etc/ssh/sshd_config || echo 'ClientAliveCountMax 2' >> /etc/ssh/sshd_config) && sshd -t && systemctl reload sshd",
		RollbackHint: "如长连接脚本受影响，可适当调大 ClientAliveInterval（如 600）并 reload sshd。",
	},
	"S07": {
		RiskAnalysis: "口令有效期过长或无限制会增加弱口令与历史密码泄露风险，等保三级要求定期更换口令（建议 90 天）。",
		FixSteps:     "1. 在 /etc/login.defs 中设置 PASS_MAX_DAYS 90、PASS_MIN_LEN 8、PASS_WARN_AGE 7；2. 对存量账号按需执行 chage -M 90。",
		FixCommand:   "sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 90/' /etc/login.defs",
		RollbackHint: "如有服务账号不希望到期锁定，可对其单独执行 chage -M 99999 <service_user>。",
	},
	"S08": {
		RiskAnalysis: "主机防火墙未启用会导致监听端口直接暴露在同网段，缺乏网络层纵深防御。",
		FixSteps:     "1. 先盘点 SSH(22) 及业务必需端口并配置放行规则；2. 启用 firewalld 或 ufw；3. 验证业务连通性。",
		FixCommand:   "systemctl enable --now firewalld && firewall-cmd --permanent --add-service=ssh && firewall-cmd --reload",
		RollbackHint: "若误阻断业务，立即放行对应端口或临时执行 systemctl stop firewalld 恢复。",
	},
	"S09": {
		RiskAnalysis: "auditd 或 systemd-journald 未正常运行会导致安全事件无法留存审计证据，违反等保三级「安全审计」要求。",
		FixSteps:     "1. 检查 /var/log 磁盘空间；2. 启用并启动 auditd 与 systemd-journald；3. 核验服务状态。",
		FixCommand:   "systemctl enable --now auditd systemd-journald && systemctl is-active auditd systemd-journald",
		RollbackHint: "如磁盘 I/O 压力大，可通过 /etc/audit/auditd.conf 调整日志轮转大小与数量。",
	},
	"S09B": {
		RiskAnalysis: "auditd 规则数为 0 意味着内核级安全审计未覆盖关键文件变更与特权操作，无法满足等保三级审计细粒度要求。",
		FixSteps:     "1. 在 /etc/audit/rules.d/hardening.rules 中添加 /etc/passwd、/etc/shadow、/etc/sudoers、删除操作等监控规则；2. 执行 augenrules --load 加载规则。",
		FixCommand:   "printf '%s\\n' '-w /etc/passwd -p wa -k identity' '-w /etc/shadow -p wa -k identity' '-w /etc/sudoers -p wa -k scope' > /etc/audit/rules.d/99-aiops.rules && augenrules --load && auditctl -l",
		RollbackHint: "删除 /etc/audit/rules.d/99-aiops.rules 并重新执行 augenrules --load 即可回退。",
	},
	"S10": {
		RiskAnalysis: "未启用登录失败锁定策略（pam_faillock/pam_tally2），易遭受口令暴力破解攻击。",
		FixSteps:     "1. 备份 /etc/pam.d/common-auth 或 system-auth；2. 配置连续失败 5 次锁定 300 秒策略；3. 保留当前 root/sysadmin 会话另开窗口测试登录。",
		FixCommand:   "# 请先备份 /etc/pam.d/ 后按发行版启用 pam_faillock（deny=5 unlock_time=300）",
		RollbackHint: "切勿关闭当前有效 SSH 会话，异常时直接用备份覆盖 /etc/pam.d/ 对应文件。",
	},
	"S11": {
		RiskAnalysis: "启用了 telnet/rsh/tftp 等明文或高危遗留服务，存在凭据明文窃听与未授权访问的严重隐患。",
		FixSteps:     "1. 确认无老旧设备强依赖；2. 立即停止并禁用对应 systemd 服务；3. 在防火墙封禁对应端口。",
		FixCommand:   "systemctl disable --now <service_name>",
		RollbackHint: "若遗留业务中断，可临时 systemctl start <service_name> 并尽快安排协议迁移。",
	},
	"S12": {
		RiskAnalysis: "数据库或中间件（如 MySQL/Redis/Docker 2375）监听 0.0.0.0，极易引发横向渗透与数据泄露。",
		FixSteps:     "1. 将组件监听地址绑定到 127.0.0.1 或内网管理 IP；2. 通过防火墙配置严格源 IP 白名单；3. 禁用 Docker 未加密 2375 端口。",
		FixCommand:   "# 修改对应服务配置文件 bind-address 并配置 firewalld/ufw 源 IP 白名单",
		RollbackHint: "修改前备份中间件配置文件，调整后重启服务并验证业务连接。",
	},
	"S13": {
		RiskAnalysis: "未对 SSH 访问来源或允许用户进行限定，所有可达 IP 均可尝试认证连接。",
		FixSteps:     "1. 在 /etc/ssh/sshd_config 配置 AllowUsers 指定运维账号与来源网段；2. 或使用防火墙白名单仅放行跳板机 IP。",
		FixCommand:   "# 在 /etc/ssh/sshd_config 添加 AllowUsers sysadmin@10.0.0.0/8 后执行 sshd -t && systemctl reload sshd",
		RollbackHint: "务必在当前会话保持打开状态下另开新终端测试登录，失败立即撤销配置。",
	},
	"S15": {
		RiskAnalysis: "主机未开启统一时钟同步（chronyd/ntpd），会导致多台主机审计日志时间戳错乱，影响安全溯源。",
		FixSteps:     "1. 在 /etc/chrony.conf 配置内网 NTP 服务器地址；2. 启动并设置 chronyd 开机自启；3. 使用 chronyc sources 验证同步状态。",
		FixCommand:   "systemctl enable --now chronyd && chronyc tracking",
		RollbackHint: "配置前备份 /etc/chrony.conf，如内网 NTP 不可达先排查 UDP 123 端口连通性。",
	},
}

func buildOfflineAdviceItem(hostLabel, hostKey string, c CheckItem) AIAdviceItem {
	priority := "P2 建议"
	if c.Level == "CRIT" {
		priority = "P0 紧急"
	} else if c.Level == "WARN" {
		priority = "P1 高危"
	}
	kb, ok := complianceKnowledgeBase[c.ID]
	if !ok {
		kb = complianceKnowledge{
			RiskAnalysis: fmt.Sprintf("检查项 %s（%s）处于 %s 状态，不符合等保三级「%s」基线要求。", c.ID, c.Title, c.Level, c.Domain),
			FixSteps:     "1. 结合当前核查详情确认偏离原因；2. 在测试环境验证配置变更影响；3. 按整改建议执行加固并复测。",
			FixCommand:   c.Advice,
			RollbackHint: "变更前备份原始配置文件，并在维护窗口内逐台验证。",
		}
	}
	cmd := kb.FixCommand
	if fix, exists := hardenFixes[c.ID]; exists {
		if built := strings.TrimSpace(fix.Build(c.Detail)); built != "" {
			cmd = built
		}
	}
	if strings.TrimSpace(cmd) == "" {
		cmd = c.Advice
	}
	return AIAdviceItem{
		Priority:      priority,
		Host:          hostLabel,
		HostKey:       hostKey,
		CheckID:       c.ID,
		Domain:        c.Domain,
		Title:         c.Title,
		Level:         c.Level,
		CurrentDetail: c.Detail,
		RiskAnalysis:  kb.RiskAnalysis,
		FixSteps:      kb.FixSteps,
		FixCommand:    cmd,
		RollbackHint:  kb.RollbackHint,
	}
}

func buildComplianceReviewMarkdown(rec AIComplianceReview) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("# AI 合规评估与修改意见报告\n\n"))
	b.WriteString(fmt.Sprintf("- **评估时间**：%s\n", rec.CreatedAt))
	b.WriteString(fmt.Sprintf("- **评估引擎**：%s（%s）\n", rec.Model, rec.Mode))
	b.WriteString(fmt.Sprintf("- **评估范围**：%s\n", rec.Scope))
	b.WriteString(fmt.Sprintf("- **综合风险评级**：%s\n\n", rec.RiskLevel))
	b.WriteString("## 一、总体合规结论\n\n")
	b.WriteString(rec.Summary + "\n\n")
	if len(rec.Items) == 0 {
		b.WriteString("## 二、逐项修改意见\n\n当前评估范围内未发现不合规项，建议保持定期合规复检。\n")
		return b.String()
	}
	b.WriteString("## 二、优先整改与修改意见\n\n")
	for i, it := range rec.Items {
		b.WriteString(fmt.Sprintf("### %d. [%s] %s · %s (%s / %s)\n\n", i+1, it.Priority, it.CheckID, it.Title, it.Host, it.Domain))
		b.WriteString(fmt.Sprintf("- **当前核查结果**：`%s`\n", it.CurrentDetail))
		b.WriteString(fmt.Sprintf("- **合规风险分析**：%s\n", it.RiskAnalysis))
		b.WriteString(fmt.Sprintf("- **分步修改意见**：%s\n", it.FixSteps))
		if strings.TrimSpace(it.FixCommand) != "" {
			b.WriteString(fmt.Sprintf("- **参考加固命令**：\n```bash\n%s\n```\n", it.FixCommand))
		}
		if strings.TrimSpace(it.RollbackHint) != "" {
			b.WriteString(fmt.Sprintf("- **回滚与注意事项**：%s\n", it.RollbackHint))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func generateOfflineComplianceReview(run RunRecord, hostFilter, domainFilter, checkIDFilter string) AIComplianceReview {
	start := time.Now()
	var items []AIAdviceItem
	hostCount := 0
	critCnt, warnCnt, okCnt := 0, 0, 0
	domainBad := map[string]int{}

	for _, hr := range run.Results {
		if hostFilter != "" && hr.Key != hostFilter && hr.HostID != hostFilter && hr.Name != hostFilter && hr.IP != hostFilter {
			continue
		}
		hostCount++
		hostLabel := hr.Name
		if hr.IP != "" {
			hostLabel = fmt.Sprintf("%s (%s)", hr.Name, hr.IP)
		}
		for _, c := range hr.Checks {
			if domainFilter != "" && c.Domain != domainFilter {
				continue
			}
			if checkIDFilter != "" && c.ID != checkIDFilter {
				continue
			}
			switch c.Level {
			case "OK":
				okCnt++
			case "CRIT":
				critCnt++
				domainBad[c.Domain]++
				items = append(items, buildOfflineAdviceItem(hostLabel, hr.Key, c))
			case "WARN":
				warnCnt++
				domainBad[c.Domain]++
				items = append(items, buildOfflineAdviceItem(hostLabel, hr.Key, c))
			}
		}
	}

	sort.Slice(items, func(i, j int) bool {
		if items[i].Level != items[j].Level {
			return items[i].Level == "CRIT"
		}
		if items[i].CheckID != items[j].CheckID {
			return items[i].CheckID < items[j].CheckID
		}
		return items[i].Host < items[j].Host
	})

	riskLevel := "PASS"
	switch {
	case critCnt > 0:
		riskLevel = "HIGH"
	case warnCnt >= 5:
		riskLevel = "MEDIUM"
	case warnCnt > 0:
		riskLevel = "LOW"
	}

	scopeParts := []string{}
	if hostFilter != "" {
		scopeParts = append(scopeParts, "主机="+hostFilter)
	} else {
		scopeParts = append(scopeParts, fmt.Sprintf("全部受检主机(%d台)", hostCount))
	}
	if domainFilter != "" {
		scopeParts = append(scopeParts, "控制域="+domainFilter)
	}
	if checkIDFilter != "" {
		scopeParts = append(scopeParts, "检查项="+checkIDFilter)
	}
	scope := strings.Join(scopeParts, " · ")

	var summary string
	if critCnt == 0 && warnCnt == 0 {
		summary = fmt.Sprintf("本次共评估 %d 台主机、%d 项合规指标，全部通过等保三级基线核查，整体合规状态良好。建议持续保持周期性基线巡检与变更复核。", hostCount, okCnt)
	} else {
		var topDomains []string
		for d, cnt := range domainBad {
			topDomains = append(topDomains, fmt.Sprintf("%s(%d项)", d, cnt))
		}
		sort.Strings(topDomains)
		summary = fmt.Sprintf("本次共评估 %d 台主机，发现严重不合规（CRIT）%d 项、警告不合规（WARN）%d 项、合规通过 %d 项；主要薄弱控制域集中在：%s。建议严格按照 P0→P1→P2 优先级在维护窗口内先备份配置、再通过「安全加固」模块逐步整改并复测。",
			hostCount, critCnt, warnCnt, okCnt, strings.Join(topDomains, "、"))
	}

	rec := AIComplianceReview{
		ID:           newID("ai_"),
		CreatedAt:    time.Now().Format("2006-01-02 15:04:05"),
		RunID:        run.ID,
		Scope:        scope,
		HostFilter:   hostFilter,
		DomainFilter: domainFilter,
		Mode:         "offline",
		Model:        "离线等保三级专家引擎",
		RiskLevel:    riskLevel,
		Summary:      summary,
		Items:        items,
		DurationMs:   time.Since(start).Milliseconds(),
	}
	rec.Markdown = buildComplianceReviewMarkdown(rec)
	return rec
}

func buildLLMCompliancePrompt(base AIComplianceReview, extraPrompt string) (string, string) {
	systemPrompt := `你是资深 Linux 系统安全与等保三级（GB/T 22239-2019）合规专家。
请根据提供的巡检不合规清单，给出简洁、专业、可落地的合规评估结论和逐项修改意见。
输出要求：
1. 先给出总体风险评估结论（包含最紧迫的 2~3 个风险点与整体整改顺序建议）；
2. 按优先级逐项给出：风险原因、分步修改意见、可直接执行的 Linux 加固命令、业务影响与回滚方案；
3. 使用清晰的中文 Markdown 格式输出，命令请放在 bash 代码块中。`
	if strings.TrimSpace(extraPrompt) != "" {
		systemPrompt += "\n补充要求：" + strings.TrimSpace(extraPrompt)
	}

	var user bytes.Buffer
	user.WriteString(fmt.Sprintf("评估范围：%s\n初步统计：%s\n\n以下是本次检测发现的不合规项清单：\n", base.Scope, base.Summary))
	limit := len(base.Items)
	if limit > 40 {
		limit = 40
	}
	for i := 0; i < limit; i++ {
		it := base.Items[i]
		user.WriteString(fmt.Sprintf("%d. 主机=%s | 编号=%s | 控制域=%s | 检查项=%s | 级别=%s | 当前核查结果=%s | 默认建议=%s\n",
			i+1, it.Host, it.CheckID, it.Domain, it.Title, it.Level, it.CurrentDetail, it.FixCommand))
	}
	if len(base.Items) > limit {
		user.WriteString(fmt.Sprintf("\n（其余 %d 项已省略，请针对共性问题一并给出批量整改建议）\n", len(base.Items)-limit))
	}
	return systemPrompt, user.String()
}

func (srv *Server) handleAIConfig(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, srv.store.GetSafeAIConfig())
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
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式错误"})
			return
		}
		srv.store.SaveAIConfig(AIConfig{
			Enabled:     req.Enabled,
			BaseURL:     strings.TrimSpace(req.BaseURL),
			Model:       strings.TrimSpace(req.Model),
			APIKey:      strings.TrimSpace(req.APIKey),
			TimeoutSec:  req.TimeoutSec,
			Temperature: req.Temperature,
			ExtraPrompt: strings.TrimSpace(req.ExtraPrompt),
		}, req.ClearAPIKey)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "ai_config": srv.store.GetSafeAIConfig()})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
	}
}

func (srv *Server) handleAITest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	cfg := srv.store.GetAIConfig()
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
	if req.TimeoutSec > 0 {
		cfg.TimeoutSec = req.TimeoutSec
	}
	if cfg.TimeoutSec > 30 {
		cfg.TimeoutSec = 30
	}
	start := time.Now()
	reply, err := callOpenAICompatible(r.Context(), cfg, "你是连通性测试助手。", "请仅回复：OK")
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"reply":       reply,
		"duration_ms": time.Since(start).Milliseconds(),
	})
}

func (srv *Server) handleAICompliance(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		RunID   string `json:"run_id"`
		HostKey string `json:"host_key"`
		Domain  string `json:"domain"`
		CheckID string `json:"check_id"`
		Mode    string `json:"mode"` // auto | llm | offline
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	if req.Mode == "" {
		req.Mode = "auto"
	}

	var targetRun *RunRecord
	if req.RunID != "" {
		if rRec, err := srv.store.GetRun(req.RunID); err == nil && rRec.ID != "" {
			cp := rRec
			targetRun = &cp
		}
	}
	if targetRun == nil {
		runs, _ := srv.store.ListRuns(30)
		for i := range runs {
			if runs[i].TaskType == "compliance" {
				cp := runs[i]
				targetRun = &cp
				break
			}
		}
	}
	if targetRun == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "尚无等保三级合规检测记录，请先执行一次「一键合规检测」"})
		return
	}

	start := time.Now()
	review := generateOfflineComplianceReview(*targetRun, strings.TrimSpace(req.HostKey), strings.TrimSpace(req.Domain), strings.TrimSpace(req.CheckID))

	aiCfg := srv.store.GetAIConfig()
	useLLM := false
	switch req.Mode {
	case "llm":
		useLLM = true
	case "auto":
		useLLM = aiCfg.Enabled && strings.TrimSpace(aiCfg.BaseURL) != "" && strings.TrimSpace(aiCfg.Model) != ""
	}

	var llmNote string
	if useLLM {
		sysPrompt, userPrompt := buildLLMCompliancePrompt(review, aiCfg.ExtraPrompt)
		md, err := callOpenAICompatible(r.Context(), aiCfg, sysPrompt, userPrompt)
		if err != nil {
			if req.Mode == "llm" {
				writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "调用大模型失败：" + err.Error()})
				return
			}
			llmNote = "（外部大模型调用失败，已自动降级为离线等保专家引擎：" + err.Error() + "）"
			review.Summary += llmNote
			review.Markdown = buildComplianceReviewMarkdown(review)
		} else {
			review.Mode = "llm"
			review.Model = aiCfg.Model
			review.Markdown = md
			// 提取首段非空文本作为摘要预览
			for _, line := range strings.Split(md, "\n") {
				t := strings.TrimSpace(strings.TrimLeft(line, "#*- "))
				if len([]rune(t)) >= 12 {
					if len([]rune(t)) > 160 {
						t = string([]rune(t)[:160]) + "..."
					}
					review.Summary = t
					break
				}
			}
		}
	}

	review.DurationMs = time.Since(start).Milliseconds()
	_ = srv.store.SaveAIReview(review)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "review": review})
}

func (srv *Server) handleAIReviews(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := srv.store.ListAIReviews(30)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "reviews": list})
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if id == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "缺少 id"})
			return
		}
		_ = srv.store.DeleteAIReview(id)
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
	}
}
