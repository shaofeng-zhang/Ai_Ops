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
	Model        string         `json:"model"` // 模型名或 离线等保合规专家引擎（GB/T 22239-2019）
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

// newAIBatchID 生成 AI 意见报告编号：AI_年月日时间_4位随机大写字母（如 AI_20261231042652_ABCD）
func newAIBatchID() string {
	return "AI_" + newBatchID()
}

func (s *SQLStore) SaveAIReview(rec AIComplianceReview) error {
	if rec.ID == "" {
		rec.ID = newAIBatchID()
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
	return err
}

func scanAIReviewRows(rows interface {
	Next() bool
	Scan(dest ...any) error
}) []AIComplianceReview {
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
	return out
}

func (s *SQLStore) ListAIReviews(limit int) ([]AIComplianceReview, error) {
	if limit > 0 {
		rows, err := s.db.Query(`SELECT id, created_at, run_id, scope, host_filter, domain_filter, mode, model, risk_level, summary, items_json, markdown, duration_ms
			FROM ai_reviews ORDER BY created_at DESC, rowid DESC LIMIT ?`, limit)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		return scanAIReviewRows(rows), nil
	}
	rows, err := s.db.Query(`SELECT id, created_at, run_id, scope, host_filter, domain_filter, mode, model, risk_level, summary, items_json, markdown, duration_ms
		FROM ai_reviews ORDER BY created_at DESC, rowid DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAIReviewRows(rows), nil
}

func (s *SQLStore) ListAIReviewsByRunID(runID string) ([]AIComplianceReview, error) {
	if strings.TrimSpace(runID) == "" {
		return []AIComplianceReview{}, nil
	}
	rows, err := s.db.Query(`SELECT id, created_at, run_id, scope, host_filter, domain_filter, mode, model, risk_level, summary, items_json, markdown, duration_ms
		FROM ai_reviews WHERE run_id = ? ORDER BY created_at DESC, rowid DESC`, strings.TrimSpace(runID))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanAIReviewRows(rows), nil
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
	// ===== 等保合规执行标准 GB/T 22239-2019 重点条目知识库 =====
	"1.1": {
		RiskAnalysis: "不同用户名共用同一 UID 违反 GB/T 22239-2019「身份鉴别」唯一标识要求，审计日志无法精准追溯到具体操作人。",
		FixSteps:     "1. 核对共用 UID 账户的业务归属；2. 使用 usermod -u 为重复账户分配唯一 UID；3. 同步修正其主目录与文件属主。",
		FixCommand:   "usermod -u <新UID> <username>",
		RollbackHint: "变更前备份 /etc/passwd，必要时使用原 UID 恢复。",
	},
	"1.2": {
		RiskAnalysis: "未启用或配置不足的密码复杂度策略易导致弱口令产生，违反 GB/T 22239-2019「身份鉴别」口令复杂度基线。",
		FixSteps:     "1. 安装并确认 PAM 引用 pam_pwquality.so；2. 在 /etc/security/pwquality.conf.d/99-gb22239.conf 设置 minlen=8 与 minclass=3；3. 验证修改密码时复杂度生效。",
		FixCommand:   "mkdir -p /etc/security/pwquality.conf.d && printf '%s\\n' 'minlen = 8' 'minclass = 3' > /etc/security/pwquality.conf.d/99-gb22239.conf",
		RollbackHint: "删除 /etc/security/pwquality.conf.d/99-gb22239.conf 即可恢复默认策略。",
	},
	"1.3": {
		RiskAnalysis: "口令最长使用期限超过 90 天或未限制，违反 GB/T 22239-2019 定期更换口令要求，增加凭据泄露后被长期滥用风险。",
		FixSteps:     "1. 在 /etc/login.defs 设置 PASS_MAX_DAYS 90；2. 对存量可登录人工账户执行 chage -M 90；3. 排除非交互服务账号避免业务中断。",
		FixCommand:   "sed -i 's/^[[:space:]]*PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' /etc/login.defs && chage -M 90 <username>",
		RollbackHint: "如特定自动化账号需免过期，可执行 chage -M 99999 <service_user>。",
	},
	"1.6": {
		RiskAnalysis: "未禁止近期口令重复使用，用户在口令过期后可反复切回旧密码，削弱定期改密机制的有效性。",
		FixSteps:     "1. 备份 /etc/pam.d/common-password 或 system-auth；2. 在 pam_pwhistory.so 或 pam_unix.so 添加 remember=5；3. 保留当前会话验证 passwd 正常。",
		FixCommand:   "# 在 /etc/pam.d/ 对应密码策略文件中配置 pam_pwhistory.so remember=5",
		RollbackHint: "操作前备份 /etc/pam.d/ 文件，异常时立即覆盖恢复。",
	},
	"1.7": {
		RiskAnalysis: "存在空口令账户严重违反 GB/T 22239-2019「身份鉴别」核心要求，攻击者可无需认证直接登录主机。",
		FixSteps:     "1. 立即核查空口令账户来源；2. 对非必要账户执行 passwd -l 锁定；3. 对保留账户强制设置高强度口令。",
		FixCommand:   "passwd -l <username>   # 或 passwd <username> 设置强口令",
		RollbackHint: "如需恢复账号登录，可执行 passwd -u <username> 解锁。",
	},
	"1.8": {
		RiskAnalysis: "账户口令命中弱口令字典，极易被暴力破解或撞库攻破。",
		FixSteps:     "1. 立即通知账户持有人强制修改为 ≥8 位且含至少 3 类字符的强口令；2. 复查近期登录日志排查异常登录。",
		FixCommand:   "passwd <username> && chage -d 0 <username>",
		RollbackHint: "强口令修改无需回滚，确保变更同步至密码库/堡垒机。",
	},
	"1.9": {
		RiskAnalysis: "存在除 root 外的 UID=0 超级特权账号，违反 GB/T 22239-2019 唯一特权标识与最小权限原则。",
		FixSteps:     "1. 核查非 root 的 UID=0 账户用途；2. 锁定或删除非法账户，或改为普通 UID 并通过 sudo 精细授权。",
		FixCommand:   "usermod -L <username> && chage -E 0 <username>",
		RollbackHint: "操作前备份 /etc/passwd 与 /etc/shadow，必要时按备份还原。",
	},
	"1.10": {
		RiskAnalysis: "未配置登录失败锁定（pam_faillock/pam_tally2），系统易遭受口令暴力破解攻击。",
		FixSteps:     "1. 备份 /etc/pam.d/ 相关认证文件；2. 配置连续失败 5 次锁定 300 秒（deny=5 unlock_time=300）；3. 保持当前会话另开终端验证登录。",
		FixCommand:   "# 配置 /etc/security/faillock.conf (deny=5, unlock_time=300) 并在 PAM 中启用 pam_faillock.so",
		RollbackHint: "切勿关闭当前 SSH 窗口，如锁定策略异常可用 faillock --user <u > --reset 解锁并恢复 PAM 备份。",
	},
	"1.11": {
		RiskAnalysis: "未配置登录连接超时自动退出（TMOUT 与 SSH ClientAlive），无人值守终端存在被接管风险。",
		FixSteps:     "1. 在 /etc/profile.d/tmout.sh 配置 export TMOUT=600；2. 在 /etc/ssh/sshd_config 配置 ClientAliveInterval 300 与 ClientAliveCountMax 2；3. sshd -t 验证后重载 sshd。",
		FixCommand:   "printf '%s\\n' 'export TMOUT=600' 'readonly TMOUT' > /etc/profile.d/tmout.sh && sshd -t && systemctl reload sshd",
		RollbackHint: "如长连接交互任务受影响，可调大超时值或移除 /etc/profile.d/tmout.sh。",
	},
	"1.12": {
		RiskAnalysis: "远程管理缺少加密保护或存在 Telnet/rlogin/rsh/VNC 明文监听，违反 GB/T 22239-2019 鉴别信息防窃听要求。",
		FixSteps:     "1. 确保 OpenSSH 服务正常运行；2. 停用并卸载 Telnet/rsh/rlogin/rexec/VNC 等明文远程管理服务。",
		FixCommand:   "systemctl enable --now sshd && systemctl disable --now telnet.socket rsh.socket 2>/dev/null || true",
		RollbackHint: "确认替代加密通道可用后再停用遗留明文通道。",
	},
	"1.13": {
		RiskAnalysis: "系统存在 Telnet/rlogin/rsh/tftp 等明文服务程序、配置或客户端，存在明文凭据泄露风险。",
		FixSteps:     "1. 停止对应服务并禁用 xinetd/inetd 项；2. 使用包管理器卸载明文服务端与客户端软件包。",
		FixCommand:   "systemctl disable --now telnet.socket tftp.socket 2>/dev/null || true",
		RollbackHint: "如有特殊遗留设备调试需求，请通过受控跳板机临时处理。",
	},
	"1.14": {
		RiskAnalysis: "远程运维管理仅依赖单因素口令鉴别，未满足 GB/T 22239-2019 对重要管理登录采用两种及以上组合鉴别技术的要求。",
		FixSteps:     "1. 规划通过堡垒机/统一身份认证平台启用口令+动态令牌(OTP)/UKey 双因素登录；2. 或在主机侧接入 pam_google_authenticator/pam_u2f 并配置 SSH AuthenticationMethods。",
		FixCommand:   "# 推荐通过堡垒机强制双因素认证，或在主机侧部署 pam_google_authenticator + AuthenticationMethods publickey,keyboard-interactive",
		RollbackHint: "启用前务必保留应急维护会话并预留备用验证码。",
	},
	"1.15": {
		RiskAnalysis: "SSH 加密套件包含弱算法或未显式收紧，存在降级攻击与已知密码学漏洞风险。",
		FixSteps:     "1. 备份 /etc/ssh/sshd_config；2. 显式配置强 Ciphers/MACs/KexAlgorithms（禁用 CBC/3DES/RC4/SHA1/MD5/group1）；3. 执行 sshd -t 验证后重载 sshd。",
		FixCommand:   "# 在 /etc/ssh/sshd_config.d/99-crypto.conf 配置 AES-GCM/ChaCha20、hmac-sha2、curve25519 等强套件后 sshd -t && systemctl reload sshd",
		RollbackHint: "验证旧版运维客户端兼容性，如无法协商可移除新 drop-in 配置并 reload sshd。",
	},
	"1.16": {
		RiskAnalysis: "允许 root 直接通过 SSH 远程登录极易成为暴力破解重点目标，且不利于操作责任追溯。",
		FixSteps:     "1. 确认已配置具备 sudo 权限的普通运维账号（如 sysadmin）；2. 在 /etc/ssh/sshd_config 设置 PermitRootLogin no；3. 执行 sshd -t && systemctl reload sshd 并新开窗口验证。",
		FixCommand:   "sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd",
		RollbackHint: "保持当前 SSH 会话不断开，验证新连接失败时立即还原 sshd_config 并 reload。",
	},
	"2.2": {
		RiskAnalysis: "系统内置默认账户具备可登录 Shell 或空口令会扩大攻击面，违反 GB/T 22239-2019「访问控制」默认账户处理要求。",
		FixSteps:     "1. 核对告警默认账户无交互式登录需求；2. 将其 Shell 改为 /sbin/nologin 并锁定口令。",
		FixCommand:   "usermod -s /sbin/nologin <username> && passwd -l <username>",
		RollbackHint: "如遇依赖服务异常，可用 usermod -s /bin/bash <username> 恢复原 Shell。",
	},
	"2.6": {
		RiskAnalysis: "未通过 pam_wheel.so 限制 su 使用范围，任意普通用户知晓 root 口令即可提权。",
		FixSteps:     "1. 确认运维账号已加入 wheel 或 sudo 组；2. 在 /etc/pam.d/su 中启用 auth required pam_wheel.so use_uid。",
		FixCommand:   "sed -i 's/^#[[:space:]]*\\(auth[[:space:]]*required[[:space:]]*pam_wheel\\.so.*\\)/\\1/' /etc/pam.d/su",
		RollbackHint: "保留当前 root/sudo 会话测试 su 切换，异常时还原 /etc/pam.d/su 备份。",
	},
	"2.8": {
		RiskAnalysis: "默认 umask 过于宽松（如 022）会导致新建文件对同组或其他用户可读，增加敏感信息泄露风险。",
		FixSteps:     "1. 在 /etc/login.defs 设置 UMASK 027；2. 在 /etc/profile.d/umask.sh 设置 umask 027；3. 核查应用共享目录权限不受影响。",
		FixCommand:   "sed -i 's/^[[:space:]]*UMASK.*/UMASK           027/' /etc/login.defs && echo 'umask 027' > /etc/profile.d/umask.sh",
		RollbackHint: "如应用出现文件权限不足，可恢复 UMASK 022 并细化目录 ACL。",
	},
	"2.10": {
		RiskAnalysis: "关键系统凭据或授权文件权限过宽可能导致非特权用户读取密码哈希或篡改安全配置。",
		FixSteps:     "1. 收紧 /etc/passwd、/etc/shadow、/etc/group、/etc/gshadow、/etc/sudoers、sshd_config、auditd.conf 与 grub.cfg 权限；2. 核验属主为 root。",
		FixCommand:   "chmod 644 /etc/passwd /etc/group /etc/login.defs && chmod 600 /etc/shadow /etc/gshadow /etc/ssh/sshd_config && chmod 440 /etc/sudoers",
		RollbackHint: "修改前使用 stat 记录原权限，异常时按原值恢复。",
	},
	"2.11": {
		RiskAnalysis: "未启用 SELinux/AppArmor/KySec 等强制访问控制（MAC）机制，访问控制仅依赖传统 DAC，无法有效遏制进程越权。",
		FixSteps:     "1. 评估业务与 MAC 策略兼容性；2. 先切换至 permissive/complain 模式收集告警并生成策略；3. 切换至 enforcing 强制模式。",
		FixCommand:   "# RHEL/CentOS/Rocky: 在 /etc/selinux/config 设置 SELINUX=enforcing；Ubuntu/Debian: systemctl enable --now apparmor",
		RollbackHint: "如业务被策略拦截，可临时执行 setenforce 0（SELinux）或 aa-complain（AppArmor）排查。",
	},
	"2.12": {
		RiskAnalysis: "SELinux 或 AppArmor 未处于强制模式或未加载有效策略 profile，强制访问控制未实际生效。",
		FixSteps:     "1. 检查当前 SELinux/AppArmor 状态与日志；2. 修复策略拒绝项后启用 enforcing 模式并加载 profile。",
		FixCommand:   "setenforce 1   # 或检查 /etc/selinux/config 与 aa-status",
		RollbackHint: "若影响核心业务进程，临时 setenforce 0 并结合 audit2allow 放行必要规则。",
	},
	"3.1": {
		RiskAnalysis: "内核审计未启用或无有效审计规则，无法对重要用户行为和安全事件留存可追溯记录，违反 GB/T 22239-2019「安全审计」核心要求。",
		FixSteps:     "1. 启动 auditd 并设置开机自启；2. 在 /etc/audit/rules.d/ 配置账户、sudoers、SSH 及文件删除审计规则；3. 执行 augenrules --load 加载并验证。",
		FixCommand:   "systemctl enable --now auditd && augenrules --load && auditctl -l",
		RollbackHint: "若审计日志增长过快，可调整 /etc/audit/auditd.conf 轮转大小与保留份数。",
	},
	"3.2": {
		RiskAnalysis: "auditd 服务未运行或未设置开机自启，系统重启后将丢失内核级安全审计能力。",
		FixSteps:     "1. 检查 /var/log/audit 磁盘空间；2. 执行 systemctl enable --now auditd；3. 验证状态为 active 且 enabled。",
		FixCommand:   "systemctl enable --now auditd && systemctl status auditd --no-pager",
		RollbackHint: "可通过 auditd.conf 控制 max_log_file 与 num_logs 避免占满磁盘。",
	},
	"3.3": {
		RiskAnalysis: "rsyslog 或 syslog-ng 未运行/未自启，系统日志可能仅留存于内存 journald 中，重启后丢失或无法外发集中存储。",
		FixSteps:     "1. 确认已安装 rsyslog 或 syslog-ng；2. 启用并设置开机自启；3. 检查 /var/log 日志正常落盘。",
		FixCommand:   "systemctl enable --now rsyslog || systemctl enable --now syslog-ng",
		RollbackHint: "按需通过 logrotate 控制本地日志文件轮转与压缩。",
	},
	"3.9": {
		RiskAnalysis: "审计规则未启用 -e 2 不可变模式或内核禁用审计，特权账户可任意停止审计或清空规则以逃避追溯。",
		FixSteps:     "1. 确认内核引导参数不含 audit=0；2. 完善全部审计规则并测试无误后，在最后一条规则文件末尾添加 -e 2；3. 执行 augenrules --load。",
		FixCommand:   "echo '-e 2' > /etc/audit/rules.d/99-finalize.rules && augenrules --load",
		RollbackHint: "注意：-e 2 生效后本次启动周期内不可再动态修改审计规则，调整需删除该行并重启主机。",
	},
	"3.10": {
		RiskAnalysis: "缺少对账户文件、sudoers、sshd_config、pam.d 及文件删除系统调用的审计规则，无法追溯关键变更与恶意破坏行为。",
		FixSteps:     "1. 在 /etc/audit/rules.d/99-gb22239.rules 写入关键文件监控与 unlink/rename 规则；2. 执行 augenrules --load 并用 auditctl -l 确认。",
		FixCommand:   "augenrules --load && auditctl -l",
		RollbackHint: "删除 /etc/audit/rules.d/99-gb22239.rules 并重新加载即可回退。",
	},
	"4.4": {
		RiskAnalysis: "FTP/Telnet/SMB/RPC/Docker API/数据库/缓存等高危端口监听于 0.0.0.0/:: 对外暴露，极易引发未授权访问与横向渗透。",
		FixSteps:     "1. 将数据库、缓存等组件监听地址收紧至 127.0.0.1 或内网业务 IP；2. 禁用未加密 Docker 2375 端口；3. 配置主机防火墙源 IP 白名单。",
		FixCommand:   "# 修改对应组件 bind-address 并配置 firewalld/ufw 源地址白名单",
		RollbackHint: "变更前备份中间件配置文件，重启后验证上游应用连通性。",
	},
	"4.5": {
		RiskAnalysis: "管理终端 SSH 未限制允许登录账户或接入来源地址，任何可达 IP 均可尝试登录管理端口。",
		FixSteps:     "1. 在 /etc/ssh/sshd_config 配置 AllowUsers/AllowGroups 或 Match Address 限定运维跳板机网段；2. 配合防火墙限定 22 端口源 IP。",
		FixCommand:   "# 在 /etc/ssh/sshd_config 添加 AllowUsers sysadmin@10.0.0.0/8 后 sshd -t && systemctl reload sshd",
		RollbackHint: "保持当前 SSH 会话不断开并新开终端测试，失败时立即撤销配置。",
	},
	"4.6": {
		RiskAnalysis: "主机防火墙未启用或入站默认策略非拒绝模式，缺乏主机侧网络边界最小放行保护。",
		FixSteps:     "1. 先盘点并放行 SSH(22) 及全部必需业务端口；2. 启用 firewalld/ufw/nftables 并确认默认入站拒绝；3. 逐项验证业务访问。",
		FixCommand:   "systemctl enable --now firewalld && firewall-cmd --permanent --add-service=ssh && firewall-cmd --reload",
		RollbackHint: "若误阻断业务，立即放行对应端口或临时停用防火墙恢复。",
	},
	"5.1": {
		RiskAnalysis: "主机未部署或未运行防恶意代码软件，无法满足 GB/T 22239-2019「恶意代码防范」要求，存在木马/挖矿/勒索病毒植入风险。",
		FixSteps:     "1. 按单位安全架构部署统一 EDR/主机安全防病毒客户端或 ClamAV；2. 启用常驻防护并纳入定期病毒库更新。",
		FixCommand:   "# 部署单位指定防恶意代码软件或安装 clamav/clamd 并启用 freshclam 更新",
		RollbackHint: "如扫描对业务 I/O 造成压力，可配置业务数据目录白名单与错峰扫描窗口。",
	},
	"6.1": {
		RiskAnalysis: "部分关键内核安全参数未达基线（IP 转发/重定向/源路由/SYN Cookie/ASLR/ptrace 等），扩大网络与内存利用攻击面。",
		FixSteps:     "1. 确认主机非路由/容器网关（若是容器宿主机请保留 ip_forward=1）；2. 写入 /etc/sysctl.d/99-gb22239.conf；3. 执行 sysctl --system 使配置生效。",
		FixCommand:   "sysctl --system",
		RollbackHint: "删除 /etc/sysctl.d/99-gb22239.conf 并重新执行 sysctl --system 即可回退。",
	},
	"6.4": {
		RiskAnalysis: "非路由主机开启 IPv4/IPv6 转发可能导致主机被用作流量跳板绕过网络隔离。",
		FixSteps:     "1. 确认主机不承担 Docker/K8s/网关转发职责；2. 设置 net.ipv4.ip_forward=0 与 net.ipv6.conf.all.forwarding=0 并持久化。",
		FixCommand:   "sysctl -w net.ipv4.ip_forward=0 && sysctl -w net.ipv6.conf.all.forwarding=0",
		RollbackHint: "若导致容器网络异常，立即执行 sysctl -w net.ipv4.ip_forward=1 恢复。",
	},
	"6.11": {
		RiskAnalysis: "GRUB 引导配置文件权限过宽或未启用 audit=1，可能被非特权用户读取引导口令哈希或漏记早期启动审计事件。",
		FixSteps:     "1. 将 grub.cfg 权限收紧为 600；2. 在 /etc/default/grub 的 GRUB_CMDLINE_LINUX 添加 audit=1 并更新 grub 配置。",
		FixCommand:   "chmod 600 /boot/grub2/grub.cfg /boot/grub/grub.cfg 2>/dev/null || true",
		RollbackHint: "修改 /etc/default/grub 前请备份，重建 grub.cfg 后确认引导项完整。",
	},
	"7.1": {
		RiskAnalysis: "系统长时间未更新安全补丁或新内核尚未重启生效，存在已知高危漏洞被利用风险。",
		FixSteps:     "1. 在测试环境验证安全补丁兼容性；2. 维护窗口内执行系统安全更新；3. 若更新了内核则按计划重启生效。",
		FixCommand:   "# RHEL/Rocky/openEuler: dnf update --security -y；Ubuntu/Debian: apt-get update && apt-get upgrade -y",
		RollbackHint: "更新前对虚拟机打快照或备份关键配置，出现异常时回滚快照/降级软件包。",
	},
	"9.2": {
		RiskAnalysis: "sudoers 中存在宽泛全权限或免密提权规则，违背 GB/T 22239-2019 特权最小化原则。",
		FixSteps:     "1. 使用 visudo 审查 /etc/sudoers 及 /etc/sudoers.d/；2. 取消非必要免密并按运维角色收紧到具体命令白名单。",
		FixCommand:   "visudo -c && grep -rnE 'NOPASSWD|ALL=\\(ALL' /etc/sudoers /etc/sudoers.d/",
		RollbackHint: "修改前备份对应 sudoers 文件，务必通过 visudo -c 校验语法。",
	},
	"9.4": {
		RiskAnalysis: "root 可直接远程登录或存在通用命名特权账号，易引发多人共用账号、审计责任不清问题。",
		FixSteps:     "1. 确认普通运维账号+sudo 可用后设置 PermitRootLogin no；2. 排查 admin/operator/dba 等通用账号并改为实名账号。",
		FixCommand:   "sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config && sshd -t && systemctl reload sshd",
		RollbackHint: "保留当前有效 SSH 会话验证新连接，失败时立即回滚 sshd_config。",
	},

	// ===== 兼容旧批次历史编号（S01 ~ S15） =====
	"S01": {
		RiskAnalysis: "存在空口令账号违反 GB/T 22239-2019「身份鉴别」核心条款，攻击者可直接免密登录系统获取控制权。",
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
		RiskAnalysis: "存在除 root 外的 UID=0 超级特权账号，违反 GB/T 22239-2019 最小权限与三权分立原则，难以审计溯源。",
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
		RiskAnalysis: "允许 root 直接通过 SSH 远程登录极易成为暴力破解重点目标，违反 GB/T 22239-2019 身份鉴别要求。",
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
		RiskAnalysis: "未配置 SSH 空闲会话超时，运维终端长时间无人值守可能被旁路接管，不符合 GB/T 22239-2019 登录连接超时要求。",
		FixSteps:     "1. 在 /etc/ssh/sshd_config 配置 ClientAliveInterval 300 与 ClientAliveCountMax 2；2. sshd -t 验证后重载 sshd。",
		FixCommand:   "(grep -q '^ClientAliveInterval' /etc/ssh/sshd_config && sed -i 's/^ClientAliveInterval.*/ClientAliveInterval 300/' /etc/ssh/sshd_config || echo 'ClientAliveInterval 300' >> /etc/ssh/sshd_config) && (grep -q '^ClientAliveCountMax' /etc/ssh/sshd_config && sed -i 's/^ClientAliveCountMax.*/ClientAliveCountMax 2/' /etc/ssh/sshd_config || echo 'ClientAliveCountMax 2' >> /etc/ssh/sshd_config) && sshd -t && systemctl reload sshd",
		RollbackHint: "如长连接脚本受影响，可适当调大 ClientAliveInterval（如 600）并 reload sshd。",
	},
	"S07": {
		RiskAnalysis: "口令有效期过长或无限制会增加弱口令与历史密码泄露风险，GB/T 22239-2019 要求定期更换口令（建议 90 天）。",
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
		RiskAnalysis: "auditd 或 systemd-journald 未正常运行会导致安全事件无法留存审计证据，违反 GB/T 22239-2019「安全审计」要求。",
		FixSteps:     "1. 检查 /var/log 磁盘空间；2. 启用并启动 auditd 与 systemd-journald；3. 核验服务状态。",
		FixCommand:   "systemctl enable --now auditd systemd-journald && systemctl is-active auditd systemd-journald",
		RollbackHint: "如磁盘 I/O 压力大，可通过 /etc/audit/auditd.conf 调整日志轮转大小与数量。",
	},
	"S09B": {
		RiskAnalysis: "auditd 规则数为 0 意味着内核级安全审计未覆盖关键文件变更与特权操作，无法满足 GB/T 22239-2019 审计细粒度要求。",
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
		statusTxt := complianceStatusText(c)
		kb = complianceKnowledge{
			RiskAnalysis: fmt.Sprintf("检查项 %s（%s）当前为「%s」状态，偏离等保合规「%s」控制域基线要求。", c.ID, c.Title, statusTxt, c.Domain),
			FixSteps:     "1. 结合当前核查详情确认偏离原因；2. 在测试环境验证配置变更影响；3. 按整改建议在维护窗口执行加固并复测。",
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
	b.WriteString("# AI 等保合规评估与修改意见报告\n\n")
	b.WriteString(fmt.Sprintf("- **评估标准**：等保合规\n"))
	b.WriteString(fmt.Sprintf("- **评估时间**：%s\n", rec.CreatedAt))
	b.WriteString(fmt.Sprintf("- **评估引擎**：%s（%s）\n", rec.Model, rec.Mode))
	b.WriteString(fmt.Sprintf("- **评估范围**：%s\n", rec.Scope))
	b.WriteString(fmt.Sprintf("- **综合风险评级**：%s\n\n", rec.RiskLevel))
	b.WriteString("## 一、总体合规结论\n\n")
	b.WriteString(rec.Summary + "\n\n")
	if len(rec.Items) == 0 {
		b.WriteString("## 二、逐项修改意见\n\n当前评估范围内未发现自动检测不合规项，建议保持定期合规复检并关注待人工确认项。\n")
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
	critCnt, warnCnt, okCnt, manualCnt, naCnt, nopermCnt := 0, 0, 0, 0, 0, 0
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
			case "MANUAL":
				manualCnt++
			case "NA":
				naCnt++
			case "NOPERM":
				nopermCnt++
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

	extraStats := ""
	if manualCnt > 0 || nopermCnt > 0 || naCnt > 0 {
		extraStats = fmt.Sprintf("（另有待人工确认 %d 项、不适用 %d 项、无法检测 %d 项）", manualCnt, naCnt, nopermCnt)
	}

	var summary string
	if critCnt == 0 && warnCnt == 0 {
		summary = fmt.Sprintf("本次共评估 %d 台主机、%d 项自动化合规指标，均符合等保合规基线要求%s。建议持续保持周期性基线巡检与变更复核。", hostCount, okCnt, extraStats)
	} else {
		var topDomains []string
		for d, cnt := range domainBad {
			topDomains = append(topDomains, fmt.Sprintf("%s(%d项)", d, cnt))
		}
		sort.Strings(topDomains)
		summary = fmt.Sprintf("本次依据等保合规要求共评估 %d 台主机，发现高风险不合规（CRIT）%d 项、部分合规/中低风险不合规（WARN）%d 项、合规通过 %d 项%s；主要薄弱控制域集中在：%s。建议严格按照 P0→P1→P2 优先级在维护窗口内先备份配置、再通过「安全加固」模块逐步整改并复测。",
			hostCount, critCnt, warnCnt, okCnt, extraStats, strings.Join(topDomains, "、"))
	}

	rec := AIComplianceReview{
		ID:           newAIBatchID(),
		CreatedAt:    time.Now().Format("2006-01-02 15:04:05"),
		RunID:        run.ID,
		Scope:        scope,
		HostFilter:   hostFilter,
		DomainFilter: domainFilter,
		Mode:         "offline",
		Model:        "离线等保合规专家引擎",
		RiskLevel:    riskLevel,
		Summary:      summary,
		Items:        items,
		DurationMs:   time.Since(start).Milliseconds(),
	}
	rec.Markdown = buildComplianceReviewMarkdown(rec)
	return rec
}

func buildLLMCompliancePrompt(base AIComplianceReview, extraPrompt string) (string, string) {
	systemPrompt := `你是资深 Linux 系统安全与等保合规专家。
请根据提供的巡检不合规清单，给出简洁、专业、可落地的合规评估结论和逐项修改意见。
输出要求：
1. 先给出总体风险评估结论（包含最紧迫的 2~3 个风险点与整体整改顺序建议）；
2. 按优先级逐项给出：风险原因、分步修改意见、可直接执行的 Linux 加固命令、业务影响与回滚方案；
3. 使用清晰的中文 Markdown 格式输出，命令请放在 bash 代码块中。`
	if strings.TrimSpace(extraPrompt) != "" {
		systemPrompt += "\n补充要求：" + strings.TrimSpace(extraPrompt)
	}

	var user bytes.Buffer
	user.WriteString(fmt.Sprintf("评估标准：等保合规\n评估范围：%s\n初步统计：%s\n\n以下是本次检测发现的不合规项清单：\n", base.Scope, base.Summary))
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
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "尚无等保合规检测记录，请先执行一次「一键合规检测」"})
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
			llmNote = "（外部大模型调用失败，已自动降级为离线等保合规专家引擎：" + err.Error() + "）"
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
		list, err := srv.store.ListAIReviews(0)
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

// SingleHardenAdvice 针对单台主机当前操作系统与单个安全加固基线问题的 AI 修改意见
type SingleHardenAdvice struct {
	ID            string `json:"id"`
	CreatedAt     string `json:"created_at"`
	RunID         string `json:"run_id"`
	HostKey       string `json:"host_key"`
	HostName      string `json:"host_name"`
	HostIP        string `json:"host_ip"`
	HostOS        string `json:"host_os"`
	HostOSID      string `json:"host_os_id,omitempty"`
	HostOSVer     string `json:"host_os_ver,omitempty"`
	HostKernel    string `json:"host_kernel"`
	HostArch      string `json:"host_arch,omitempty"`
	CheckID       string `json:"check_id"`
	Domain        string `json:"domain"`
	Title         string `json:"title"`
	Level         string `json:"level"`
	RiskLevel     string `json:"risk_level,omitempty"`
	CurrentDetail string `json:"current_detail"`
	Priority      string `json:"priority"`
	Mode          string `json:"mode"`  // llm | offline
	Model         string `json:"model"` // 模型名或 离线等保合规专家引擎
	RiskAnalysis  string `json:"risk_analysis"`
	FixSteps      string `json:"fix_steps"`
	FixCommand    string `json:"fix_command"`
	VerifyCommand string `json:"verify_command"`
	RollbackHint  string `json:"rollback_hint"`
	OSNote        string `json:"os_note,omitempty"`
	Markdown      string `json:"markdown"`
	DurationMs    int64  `json:"duration_ms"`
}

func detectOSFamilyNote(osName, osID, checkID string) (string, string) {
	low := strings.ToLower(osName + " " + osID)
	isDeb := strings.Contains(low, "ubuntu") || strings.Contains(low, "debian") || strings.Contains(low, "uos") || strings.Contains(low, "deepin")
	isRHEL := strings.Contains(low, "centos") || strings.Contains(low, "rhel") || strings.Contains(low, "red hat") ||
		strings.Contains(low, "rocky") || strings.Contains(low, "alma") || strings.Contains(low, "kylin") ||
		strings.Contains(low, "openeuler") || strings.Contains(low, "anolis") || strings.Contains(low, "fedora")
	isSUSE := strings.Contains(low, "suse") || strings.Contains(low, "sles")

	switch {
	case isDeb:
		note := "当前主机为 Debian/Ubuntu 系系统：软件包管理使用 apt，PAM 策略文件位于 /etc/pam.d/common-password、/etc/pam.d/common-auth，SSH 服务名通常为 ssh（systemctl reload ssh），默认防火墙为 ufw/nftables，认证日志位于 /var/log/auth.log。"
		verify := "sshd -t && systemctl status ssh --no-pager"
		if strings.HasPrefix(checkID, "3.") {
			verify = "systemctl status auditd rsyslog --no-pager && auditctl -l | head -n 20"
		} else if checkID == "4.6" {
			verify = "ufw status verbose || nft list ruleset | head -n 30"
		} else if strings.HasPrefix(checkID, "6.") {
			verify = "sysctl -p /etc/sysctl.d/99-gb22239.conf 2>/dev/null; sysctl net.ipv4.ip_forward net.ipv4.tcp_syncookies kernel.randomize_va_space fs.suid_dumpable"
		} else if strings.HasPrefix(checkID, "1.") {
			verify = "grep -E '^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE)' /etc/login.defs; grep -E '^(PermitRootLogin|ClientAliveInterval)' /etc/ssh/sshd_config"
		} else if strings.HasPrefix(checkID, "2.") {
			verify = "stat -c '%a %n' /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/ssh/sshd_config"
		}
		return note, verify
	case isRHEL:
		note := "当前主机为 RHEL/CentOS/国产 RPM 系系统：软件包管理使用 dnf/yum，PAM 策略文件位于 /etc/pam.d/system-auth、/etc/pam.d/password-auth（或通过 authselect 管理），SSH 服务名为 sshd（systemctl reload sshd），默认防火墙为 firewalld，认证日志位于 /var/log/secure。"
		verify := "sshd -t && systemctl status sshd --no-pager"
		if strings.HasPrefix(checkID, "3.") {
			verify = "systemctl status auditd rsyslog --no-pager && auditctl -l | head -n 20"
		} else if checkID == "4.6" {
			verify = "firewall-cmd --state && firewall-cmd --list-all"
		} else if strings.HasPrefix(checkID, "6.") {
			verify = "sysctl --system >/dev/null && sysctl net.ipv4.ip_forward net.ipv4.tcp_syncookies kernel.randomize_va_space fs.suid_dumpable"
		} else if strings.HasPrefix(checkID, "1.") {
			verify = "grep -E '^(PASS_MAX_DAYS|PASS_MIN_DAYS|PASS_WARN_AGE)' /etc/login.defs; grep -E '^(PermitRootLogin|ClientAliveInterval)' /etc/ssh/sshd_config"
		} else if strings.HasPrefix(checkID, "2.") {
			verify = "stat -c '%a %n' /etc/passwd /etc/shadow /etc/group /etc/sudoers /etc/ssh/sshd_config"
		}
		return note, verify
	case isSUSE:
		note := "当前主机为 SUSE/openSUSE 系统：软件包管理使用 zypper，SSH 服务名为 sshd，防火墙通常为 firewalld/SuSEfirewall2。"
		return note, "sshd -t && systemctl status sshd --no-pager"
	default:
		note := "未识别到具体发行版，命令请结合主机实际发行版（Debian/Ubuntu 使用 apt/ufw/ssh，RHEL/CentOS/国产 RPM 系使用 dnf/yum/firewalld/sshd）微调后执行。"
		return note, "请执行对应配置语法校验与服务状态复核，并在平台重新执行等保合规检测验证"
	}
}

func buildSingleItemOfflineAdvice(runID string, hr HostResult, chk CheckItem, osID, osVer string) SingleHardenAdvice {
	hostLabel := fmt.Sprintf("%s (%s)", hr.Name, hr.IP)
	base := buildOfflineAdviceItem(hostLabel, hr.Key, chk)
	osName := strings.TrimSpace(hr.Sys.OS)
	if osName == "" {
		osName = "Linux（未采集到具体发行版）"
	}
	kernel := strings.TrimSpace(hr.Sys.Kernel)
	if kernel == "" {
		kernel = "-"
	}
	osNote, verifyCmd := detectOSFamilyNote(osName, osID, chk.ID)

	adv := SingleHardenAdvice{
		ID:            newAIBatchID(),
		CreatedAt:     time.Now().Format("2006-01-02 15:04:05"),
		RunID:         runID,
		HostKey:       hr.Key,
		HostName:      hr.Name,
		HostIP:        hr.IP,
		HostOS:        osName,
		HostOSID:      osID,
		HostOSVer:     osVer,
		HostKernel:    kernel,
		HostArch:      hr.Sys.Arch,
		CheckID:       chk.ID,
		Domain:        base.Domain,
		Title:         chk.Title,
		Level:         chk.Level,
		RiskLevel:     chk.RiskLevel,
		CurrentDetail: chk.Detail,
		Priority:      base.Priority,
		Mode:          "offline",
		Model:         "离线等保合规专家引擎",
		RiskAnalysis:  base.RiskAnalysis,
		FixSteps:      base.FixSteps,
		FixCommand:    base.FixCommand,
		VerifyCommand: verifyCmd,
		RollbackHint:  base.RollbackHint,
		OSNote:        osNote,
	}
	adv.Markdown = buildSingleAdviceMarkdown(adv)
	return adv
}

func buildSingleAdviceMarkdown(adv SingleHardenAdvice) string {
	var b strings.Builder
	b.WriteString(fmt.Sprintf("## [%s] %s — 定向修改意见\n\n", adv.CheckID, adv.Title))
	b.WriteString(fmt.Sprintf("- **目标主机**：%s (%s)\n", adv.HostName, adv.HostIP))
	b.WriteString(fmt.Sprintf("- **操作系统**：%s（内核：%s", adv.HostOS, adv.HostKernel))
	if adv.HostArch != "" {
		b.WriteString("，架构：" + adv.HostArch)
	}
	b.WriteString("）\n")
	b.WriteString(fmt.Sprintf("- **控制域 / 级别**：%s · %s（%s）\n", adv.Domain, adv.Level, adv.Priority))
	b.WriteString(fmt.Sprintf("- **当前核查结果**：`%s`\n\n", adv.CurrentDetail))
	b.WriteString("### 1. 风险分析\n" + adv.RiskAnalysis + "\n\n")
	if adv.OSNote != "" {
		b.WriteString("### 2. 当前系统适配说明\n" + adv.OSNote + "\n\n")
	}
	b.WriteString("### 3. 推荐修改步骤\n" + adv.FixSteps + "\n\n")
	if adv.FixCommand != "" {
		b.WriteString("### 4. 适用当前系统的参考加固命令\n```bash\n" + adv.FixCommand + "\n```\n\n")
	}
	if adv.VerifyCommand != "" {
		b.WriteString("### 5. 修改后验证命令\n```bash\n" + adv.VerifyCommand + "\n```\n\n")
	}
	if adv.RollbackHint != "" {
		b.WriteString("### 6. 业务影响与回滚方案\n" + adv.RollbackHint + "\n")
	}
	return b.String()
}

func buildLLMSingleHardenPrompt(adv SingleHardenAdvice, extraPrompt string) (string, string) {
	systemPrompt := `你是资深 Linux 系统安全与等保合规专家。
请【只针对当前这台主机的具体操作系统版本和当前这一个合规问题】给出精准、可直接落地的修改意见，不要发散讨论其他无关检查项。
输出要求（使用简洁清晰的中文 Markdown）：
1. **问题与风险说明**：结合当前核查结果简述该问题风险；
2. **适用于当前系统的修改步骤与命令**：严格适配目标操作系统发行版与版本（包管理器、服务名、PAM/防火墙/日志路径必须与当前系统一致），命令放于 bash 代码块；
3. **验证方法**：给出修改后的校验命令与预期输出；
4. **业务影响与回滚方式**：说明潜在业务影响及一键回滚步骤。`
	if strings.TrimSpace(extraPrompt) != "" {
		systemPrompt += "\n补充要求：" + strings.TrimSpace(extraPrompt)
	}
	userPrompt := fmt.Sprintf(
		"目标主机：%s (%s)\n操作系统：%s (OS_ID=%s, OS_VER=%s)\n内核与架构：%s / %s\n控制域：%s\n检查项编号：%s\n检查项标题：%s\n风险/状态级别：%s (%s)\n当前核查结果：%s\n参考基线建议：%s\n\n请仅针对上述当前系统与当前单个问题给出可直接执行的修改意见。",
		adv.HostName, adv.HostIP,
		adv.HostOS, adv.HostOSID, adv.HostOSVer,
		adv.HostKernel, adv.HostArch,
		adv.Domain, adv.CheckID, adv.Title,
		adv.Level, adv.RiskLevel,
		adv.CurrentDetail, adv.FixCommand,
	)
	return systemPrompt, userPrompt
}

// handleAIHardenAdvice 针对安全加固基线中的单台主机、单条不合规项生成定向 AI 修改意见
func (srv *Server) handleAIHardenAdvice(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		RunID   string `json:"run_id"`
		HostKey string `json:"host_key"`
		CheckID string `json:"check_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式错误"})
		return
	}
	req.HostKey = strings.TrimSpace(req.HostKey)
	req.CheckID = strings.TrimSpace(req.CheckID)
	if req.HostKey == "" || req.CheckID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少主机标识或检查项编号"})
		return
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
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "未找到对应的等保合规检测记录"})
		return
	}

	var (
		targetHost *HostResult
		targetChk  *CheckItem
	)
	for i := range targetRun.Results {
		hr := &targetRun.Results[i]
		if hr.Key == req.HostKey || hr.HostID == req.HostKey || hr.IP == req.HostKey {
			targetHost = hr
			for j := range hr.Checks {
				if hr.Checks[j].ID == req.CheckID {
					c := hr.Checks[j]
					targetChk = &c
					break
				}
			}
			break
		}
	}
	if targetHost == nil || targetChk == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "未在该批次中找到对应主机或检查项"})
		return
	}

	// 若合规批次未包含完整 OS 信息，自动从最近日常巡检批次补全
	hrCopy := *targetHost
	osID, _ := hrCopy.Details["os_id"].(string)
	osVer, _ := hrCopy.Details["os_ver"].(string)
	if strings.TrimSpace(hrCopy.Sys.OS) == "" {
		runs, _ := srv.store.ListRuns(30)
		for _, rn := range runs {
			if rn.TaskType == "daily" {
				for _, dh := range rn.Results {
					if dh.Key == hrCopy.Key || dh.IP == hrCopy.IP {
						if hrCopy.Sys.OS == "" {
							hrCopy.Sys.OS = dh.Sys.OS
						}
						if hrCopy.Sys.Kernel == "" {
							hrCopy.Sys.Kernel = dh.Sys.Kernel
						}
						if hrCopy.Sys.Arch == "" {
							hrCopy.Sys.Arch = dh.Sys.Arch
						}
						break
					}
				}
				if hrCopy.Sys.OS != "" {
					break
				}
			}
		}
	}

	start := time.Now()
	adv := buildSingleItemOfflineAdvice(targetRun.ID, hrCopy, *targetChk, osID, osVer)

	aiCfg := srv.store.GetAIConfig()
	if aiCfg.Enabled && strings.TrimSpace(aiCfg.BaseURL) != "" && strings.TrimSpace(aiCfg.Model) != "" {
		sysPrompt, userPrompt := buildLLMSingleHardenPrompt(adv, aiCfg.ExtraPrompt)
		md, err := callOpenAICompatible(r.Context(), aiCfg, sysPrompt, userPrompt)
		if err == nil && strings.TrimSpace(md) != "" {
			adv.Mode = "llm"
			adv.Model = aiCfg.Model
			adv.Markdown = md
		} else if err != nil {
			adv.OSNote = strings.TrimSpace(adv.OSNote + "\n（外部大模型调用失败，已自动降级为离线等保合规专家引擎：" + err.Error() + "）")
			adv.Markdown = buildSingleAdviceMarkdown(adv)
		}
	}
	adv.DurationMs = time.Since(start).Milliseconds()

	// 将单条定向 AI 修改意见同步保存到所有 AI 意见历史记录及报告中（命名规则：AI_日期时间_4位随机字母）
	riskLvl := "MEDIUM"
	if adv.Level == "CRIT" {
		riskLvl = "HIGH"
	}
	fixStepsFull := adv.FixSteps
	if strings.TrimSpace(adv.OSNote) != "" {
		fixStepsFull = adv.OSNote + "\n" + fixStepsFull
	}
	fixCmdFull := adv.FixCommand
	if strings.TrimSpace(adv.VerifyCommand) != "" {
		if fixCmdFull != "" {
			fixCmdFull += "\n# 验证命令:\n" + adv.VerifyCommand
		} else {
			fixCmdFull = adv.VerifyCommand
		}
	}
	aiRec := AIComplianceReview{
		ID:           adv.ID,
		CreatedAt:    adv.CreatedAt,
		RunID:        adv.RunID,
		Scope:        fmt.Sprintf("单条加固 · %s (%s) · [%s] %s", adv.HostName, adv.HostIP, adv.CheckID, adv.Title),
		HostFilter:   adv.HostKey,
		DomainFilter: adv.Domain,
		Mode:         adv.Mode,
		Model:        adv.Model,
		RiskLevel:    riskLvl,
		Summary:      fmt.Sprintf("针对 %s（%s）单条合规项 [%s] %s 的定向修改意见：%s", adv.HostName, adv.HostOS, adv.CheckID, adv.Title, adv.RiskAnalysis),
		Items: []AIAdviceItem{
			{
				Host:          fmt.Sprintf("%s (%s)", adv.HostName, adv.HostIP),
				HostKey:       adv.HostKey,
				CheckID:       adv.CheckID,
				Domain:        adv.Domain,
				Title:         adv.Title,
				Level:         adv.Level,
				Priority:      adv.Priority,
				CurrentDetail: adv.CurrentDetail,
				RiskAnalysis:  adv.RiskAnalysis,
				FixSteps:      fixStepsFull,
				FixCommand:    fixCmdFull,
				RollbackHint:  adv.RollbackHint,
			},
		},
		Markdown:   adv.Markdown,
		DurationMs: adv.DurationMs,
	}
	_ = srv.store.SaveAIReview(aiRec)

	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "advice": adv, "review": aiRec})
}

