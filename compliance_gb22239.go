package main

import (
	_ "embed"
	"fmt"
	"strings"
)

//go:embed scripts/linux_compliance_check.sh
var complianceCheckScript string

// complianceDomains 定义等保合规执行标准 GB/T 22239-2019 九大控制域（与 linux_compliance_check.sh 对齐）
var complianceDomains = []struct {
	Key  string
	Name string
}{
	{Key: "ident", Name: "身份鉴别"},
	{Key: "access", Name: "访问控制"},
	{Key: "audit", Name: "安全审计"},
	{Key: "intrusion", Name: "入侵防范"},
	{Key: "malware", Name: "恶意代码防范"},
	{Key: "kernel", Name: "系统与内核安全"},
	{Key: "patch", Name: "补丁与软件管理"},
	{Key: "data", Name: "数据安全与备份恢复"},
	{Key: "privops", Name: "特权账号与运维安全"},
}

// complianceAdviceMap 为 GB/T 22239-2019 全部 81 项检测项提供简明可落地的整改建议命令/指引
var complianceAdviceMap = map[string]string{
	// 1. 身份鉴别
	"1.1":  "为共用 UID 的用户重新分配唯一 UID：usermod -u <新UID> <用户名>",
	"1.2":  "在 /etc/security/pwquality.conf 配置 minlen = 8、minclass = 3 并在 PAM 启用 pam_pwquality.so",
	"1.3":  "在 /etc/login.defs 设置 PASS_MAX_DAYS 90，并对存量可登录账户执行 chage -M 90 <用户>",
	"1.4":  "在 /etc/login.defs 设置 PASS_MIN_DAYS 1，并对存量账户执行 chage -m 1 <用户>",
	"1.5":  "在 /etc/login.defs 设置 PASS_WARN_AGE 7，并对存量账户执行 chage -W 7 <用户>",
	"1.6":  "在 PAM（pam_pwhistory.so 或 pam_unix.so）配置 remember=5 以上防止近期口令复用",
	"1.7":  "立即锁定或为空口令账户设置强口令：passwd -l <用户> 或 passwd <用户>",
	"1.8":  "强制修改命中弱口令的账户密码，并定期使用专业弱口令扫描工具复核",
	"1.9":  "核查并删除或修改除 root 外的 UID=0 账户：usermod -L <用户> 或改为普通 UID",
	"1.10": "在 PAM 配置 pam_faillock.so（deny=5 unlock_time=300）并在 /etc/security/faillock.conf 持久化",
	"1.11": "在 /etc/profile.d/tmout.sh 设置 export TMOUT=600 readonly TMOUT，并在 sshd_config 设置 ClientAliveInterval 300 与 ClientAliveCountMax 2",
	"1.12": "确保 sshd 正常运行并关闭 Telnet/rlogin/rsh/rexec/VNC 等明文远程管理服务",
	"1.13": "卸载并禁用 telnet/rlogin/rsh/rexec/tftp 等明文服务与客户端软件包",
	"1.14": "在 SSH 与 PAM 链路接入双因素鉴别模块（如 pam_google_authenticator/OTP/动态令牌/证书+口令）",
	"1.15": "在 /etc/ssh/sshd_config 显式配置强加密套件（禁用 3DES/RC4/CBC/HMAC-MD5/SHA1 及 group1 Kex）并重载 sshd",
	"1.16": "在 /etc/ssh/sshd_config 设置 PermitRootLogin no（确认普通运维账户+sudo 可用后）并执行 sshd -t && systemctl reload sshd",

	// 2. 访问控制
	"2.1":  "结合岗位授权矩阵人工复核可登录账户与特权组（sudo/wheel）成员，清理越权授权",
	"2.2":  "将可登录的系统内置默认账户 Shell 修改为 /sbin/nologin 并锁定口令：usermod -s /sbin/nologin <用户>",
	"2.3":  "清理或锁定已过期账户及疑似测试/共享账户：usermod -L <用户> && chage -E 0 <用户>",
	"2.4":  "落实系统管理员、安全管理员、安全审计员三权分立管理制度，避免权限集中于 root",
	"2.5":  "使用 visudo 审查 /etc/sudoers 及 /etc/sudoers.d/，取消非必要 NOPASSWD 并按命令路径最小授权",
	"2.6":  "在 /etc/pam.d/su 中启用 auth required pam_wheel.so use_uid，限制仅 wheel/sudo 组可执行 su",
	"2.7":  "取消 /etc 下全局可写文件写权限（chmod o-w <文件>），并为 /tmp、/var/tmp、/dev/shm 设置粘滞位（chmod 1777）",
	"2.8":  "在 /etc/login.defs、/etc/profile 与 /etc/bashrc 中统一设置 UMASK 027（或 077）",
	"2.9":  "修正用户主目录属主并收紧权限：chown <用户> <主目录> && chmod 750 <主目录>",
	"2.10": "收紧关键系统文件权限：chmod 644 /etc/passwd /etc/group /etc/login.defs && chmod 600 /etc/shadow /etc/gshadow /etc/ssh/sshd_config && chmod 440 /etc/sudoers",
	"2.11": "启用 SELinux（enforcing）、AppArmor 或国产系统强制访问控制机制（如 KySec）",
	"2.12": "确认 SELinux 处于 enforcing 模式或 AppArmor 已加载有效 profile 并强制执行",

	// 3. 安全审计
	"3.1":  "启动 auditd 服务并在 /etc/audit/rules.d/ 配置内核级安全审计规则后执行 augenrules --load",
	"3.2":  "启用并设置 auditd 开机自启：systemctl enable --now auditd",
	"3.3":  "启用并设置 rsyslog 或 syslog-ng 开机自启：systemctl enable --now rsyslog",
	"3.4":  "在 /etc/audit/rules.d/ 添加按 auid/uid 过滤的 execve 审计规则以覆盖每个登录用户操作",
	"3.5":  "为 sudo/su/sshd_config 等关键行为审计规则添加 -k 检索标记并重载规则",
	"3.6":  "在 /etc/audit/auditd.conf 中显式设置 log_format = RAW（或 ENRICHED）及 name_format = HOSTNAME",
	"3.7":  "在 auditd.conf/logrotate 配置合理轮转策略，并配置 rsyslog 外发至集中日志服务器留存 ≥6 个月",
	"3.8":  "收紧审计日志目录权限：chmod 700 /var/log/audit && chmod 600 /var/log/audit/*，限制非授权访问",
	"3.9":  "确保引导参数未含 audit=0，在审计规则末尾启用 -e 2（不可变模式）防止审计被非法终止或篡改",
	"3.10": "在 /etc/audit/rules.d/ 添加 /etc/passwd、/etc/shadow、/etc/group、/etc/gshadow、/etc/sudoers、/etc/ssh/sshd_config、/etc/pam.d 及 unlink/rename 删除事件规则",

	// 4. 入侵防范
	"4.1":  "对照业务最小化安装清单卸载 X11/桌面环境及非必需软件包",
	"4.2":  "关闭并禁止 avahi-daemon/cups/bluetooth/rpcbind/xinetd/nfs/rsh/telnet 等非必要服务开机自启",
	"4.3":  "关闭非必需 NFS 导出与 Samba 公共共享，移除 /etc/exports 中 * / no_root_squash / insecure 及 smb.conf guest ok = yes",
	"4.4":  "关闭高危端口或将其监听地址绑定至 127.0.0.1/内网 IP，并配置主机防火墙访问控制白名单",
	"4.5":  "在 /etc/ssh/sshd_config 配置 AllowUsers/AllowGroups 或 Match Address，并配合防火墙限定运维管理源 IP",
	"4.6":  "启用主机防火墙（firewalld/ufw/nftables/iptables）并配置入站默认拒绝（DROP/REJECT）白名单策略",
	"4.7":  "建立定期漏洞扫描与安全补丁更新机制（建议高危补丁 ≤30 天内修补）",
	"4.8":  "部署主机入侵检测组件（如 Wazuh/OSSEC/Falco/青藤/云锁等 HIDS）实现实时入侵监测",
	"4.9":  "配置 rsyslog 远程转发与审计告警动作（space_left_action/SNMP Trap/SIEM 联动报警）",
	"4.10": "通过 sshd_config（AllowUsers/AllowGroups/ListenAddress）与防火墙规则双重限定 SSH 访问来源网段",
	"4.11": "结合应用安全测试、代码审计与 WAF 策略，人工核查业务输入数据的格式/长度/范围校验及防注入机制",

	// 5. 恶意代码防范
	"5.1":  "部署并启用防恶意代码软件（如 ClamAV/商业 EDR/主机安全防护软件）及其常驻防护进程",
	"5.2":  "配置 freshclam 或管理中心定时任务，确保病毒特征库更新周期 ≤7 天",
	"5.3":  "在 clamd.conf 开启 ScanOnAccess 与 OnAccessIncludePath（或启用商业防病毒实时拦截引擎）",
	"5.4":  "结合硬件 TPM/可信根与内核 IMA/SecureBoot，评估并启用引导与关键程序可信验证机制",
	"5.5":  "部署并初始化 AIDE/Tripwire 文件完整性基线库（aide --init），并配置定期定时校验任务",

	// 6. 系统与内核安全
	"6.1":  "在 /etc/sysctl.d/99-gb22239.conf 写入安全内核参数（禁转发/禁重定向/禁源路由/开 SYN Cookie/ASLR=2/ptrace_scope=1 等）并执行 sysctl --system",
	"6.2":  "在 /etc/fstab 中为 /tmp、/var/tmp、/dev/shm 配置独立挂载及 noexec,nosuid,nodev，为 /home 配置 nosuid",
	"6.3":  "核查白名单外的 SUID/SGID 文件，移除可写目录或非必需程序的特权位（chmod u-s,g-s <文件>）",
	"6.4":  "在 /etc/sysctl.d/99-gb22239.conf 设置 net.ipv4.ip_forward=0 与 net.ipv6.conf.all.forwarding=0 并生效",
	"6.5":  "启用 SYN Cookie 防护：sysctl -w net.ipv4.tcp_syncookies=1 并写入 /etc/sysctl.d/99-gb22239.conf",
	"6.6":  "设置 fs.suid_dumpable=0 并在 /etc/security/limits.d/99-core.conf 添加 * hard core 0 禁止核心转储",
	"6.7":  "启用完全 ASLR：sysctl -w kernel.randomize_va_space=2 并写入 /etc/sysctl.d/99-gb22239.conf",
	"6.8":  "限制 ptrace 调试：sysctl -w kernel.yama.ptrace_scope=1 并写入 /etc/sysctl.d/99-gb22239.conf",
	"6.9":  "使用 grub2-setpassword（或 grub-mkpasswd-pbkdf2）配置 GRUB 引导超级用户与口令保护",
	"6.10": "在 /etc/modprobe.d/disable-usb-storage.conf 添加 install usb-storage /bin/true 禁用 USB 存储设备",
	"6.11": "收紧 grub.cfg 权限为 600/400，并在 /etc/default/grub 的 GRUB_CMDLINE_LINUX 添加 audit=1 后重建 grub 配置",

	// 7. 补丁与软件管理
	"7.1":  "定期执行安全补丁更新（yum/dnf/apt 安全更新），若已安装新内核请安排维护窗口重启生效",
	"7.2":  "确保 YUM/DNF 仓库均开启 gpgcheck=1，APT 源禁用 trusted=yes 并使用可信 GPG 公钥校验",
	"7.3":  "卸载 telnet/rsh/rlogin/rexec/tftp/talk/finger/ypbind 等不安全或非必需软件包",
	"7.4":  "核查操作系统维保周期，对已过 EOL 停止安全更新的系统制定升级迁移或扩展支持方案",
	"7.5":  "升级或移除低版本 OpenSSL/Bash/Log4j2 等已知高风险组件，并结合漏扫报告持续排查业务组件",

	// 8. 数据安全与备份恢复
	"8.1":  "评估启用加密 swap（/etc/crypttab），并制定存储介质回收重用前的数据安全擦除（shred）规范",
	"8.2":  "结合 IMA/AIDE 与数据库/传输层校验机制，人工核查重要业务数据的完整性保护措施",
	"8.3":  "评估磁盘加密（LUKS）及 TLS 1.2+/国密传输加密，人工核查重要数据存储与传输保密性",
	"8.4":  "人工核查核心系统是否具备双机热备/集群/负载均衡/虚拟化 HA 等热冗余机制并定期演练",
	"8.5":  "建立定期自动备份任务或接入集中备份平台，制定保留周期并留存定期恢复演练记录",
	"8.6":  "人工核查异地/离线备份介质、异地复制策略及灾难恢复验证记录",

	// 9. 特权账号与运维安全
	"9.1":  "人工核对 UID=0、sudo/wheel 及 sudoers 授权清单，确保与《特权账号台账》保持一致",
	"9.2":  "取消非必要 NOPASSWD 全权限授权，按运维角色细化 sudo 命令白名单落实最小权限",
	"9.3":  "确保认证日志（secure/auth.log）正常落盘并配置覆盖 sudo/su 提权行为的 auditd 审计规则",
	"9.4":  "设置 PermitRootLogin no 禁止 root 直接远程登录，排查并清理 admin/operator 等共享特权账号",
	"9.5":  "为运维可登录账户设置口令有效期或账号过期时间（chage -M 90），与人员入离职流程联动",
}

// buildRemoteComplianceScript 构建发往远端主机执行的 GB/T 22239-2019 合规检测脚本。
// 优先以 root 或无密码 sudo -n 提权执行；若无 sudo 权限则自动降级为只读非 root 模式（不中断采集）。
func buildRemoteComplianceScript(catSet map[string]bool) string {
	var cats []string
	if len(catSet) > 0 {
		seen := map[string]bool{}
		for _, d := range complianceDomains {
			if catSet[d.Key] {
				cats = append(cats, d.Key)
				seen[d.Key] = true
			}
		}
		// 兼容旧定时任务中保存的 mgmt 类别
		if catSet["mgmt"] && !seen["audit"] {
			cats = append(cats, "audit")
		}
	}
	catsArg := strings.Join(cats, " ")

	var b strings.Builder
	b.WriteString("_SUPOOL_TMP=$(mktemp /tmp/supool-comp.XXXXXX 2>/dev/null || echo \"/tmp/supool-comp.$$\")\n")
	b.WriteString("trap 'rm -f \"$_SUPOOL_TMP\"' EXIT HUP INT TERM\n")
	b.WriteString("cat <<'__SUPOOL_COMPLIANCE_SCRIPT_EOF__' > \"$_SUPOOL_TMP\"\n")
	b.WriteString(strings.ReplaceAll(complianceCheckScript, "\r\n", "\n"))
	if !strings.HasSuffix(complianceCheckScript, "\n") {
		b.WriteString("\n")
	}
	b.WriteString("__SUPOOL_COMPLIANCE_SCRIPT_EOF__\n")
	b.WriteString(fmt.Sprintf("AIOPS_CATS=%s\n", shellQuote(catsArg)))
	b.WriteString("if [ \"$(id -u)\" -ne 0 ] && sudo -n true 2>/dev/null; then\n")
	b.WriteString("  sudo -n env AIOPS_MODE=1 AIOPS_IGNORE_SYSADMIN=1 AIOPS_CATS=\"$AIOPS_CATS\" sh \"$_SUPOOL_TMP\"\n")
	b.WriteString("else\n")
	b.WriteString("  AIOPS_MODE=1 AIOPS_IGNORE_SYSADMIN=1 AIOPS_CATS=\"$AIOPS_CATS\" sh \"$_SUPOOL_TMP\"\n")
	b.WriteString("fi\n")
	return b.String()
}

// mapComplianceLevel 将脚本输出的风险等级（高/中/低）与检测状态（OK/PART/FAIL/MANUAL/NA/NOPERM）
// 映射为平台统一级别（OK / WARN / CRIT / MANUAL / NA / NOPERM）。
func mapComplianceLevel(riskLvl, rawStatus string) string {
	switch strings.ToUpper(strings.TrimSpace(rawStatus)) {
	case "OK":
		return "OK"
	case "FAIL":
		if strings.TrimSpace(riskLvl) == "高" {
			return "CRIT"
		}
		return "WARN"
	case "PART":
		return "WARN"
	case "MANUAL":
		return "MANUAL"
	case "NA":
		return "NA"
	case "NOPERM":
		return "NOPERM"
	default:
		return "WARN"
	}
}

// evaluateComplianceScriptOutput 解析 linux_compliance_check.sh --aiops 结构化输出并生成 HostResult
func evaluateComplianceScriptOutput(h Host, raw string, latencyMS int64, fp string) HostResult {
	sec := parseSections(raw)
	sysKV := parseKV(sec["SYS"])

	checks := []CheckItem{}
	critCnt, warnCnt, okCnt := 0, 0, 0
	partCnt, failCnt, manualCnt, naCnt, nopermCnt := 0, 0, 0, 0, 0

	for _, line := range sec["COMPLIANCE_ROWS"] {
		if !strings.HasPrefix(line, "AIOPS_ROW\t") {
			continue
		}
		parts := strings.SplitN(line, "\t", 8)
		if len(parts) < 8 {
			continue
		}
		domain := strings.TrimSpace(parts[2])
		id := strings.TrimSpace(parts[3])
		title := strings.TrimSpace(parts[4])
		riskLvl := strings.TrimSpace(parts[5])
		rawSt := strings.ToUpper(strings.TrimSpace(parts[6]))
		detail := strings.TrimSpace(parts[7])

		level := mapComplianceLevel(riskLvl, rawSt)
		advice := ""
		if rawSt == "FAIL" || rawSt == "PART" || rawSt == "MANUAL" {
			advice = complianceAdviceMap[id]
		} else if rawSt == "NOPERM" {
			advice = "请使用 root 账户或为当前运维用户配置无密码 sudo 后重新检测"
		}

		checks = append(checks, CheckItem{
			ID:        id,
			Cat:       domain,
			Domain:    domain,
			Title:     title,
			Level:     level,
			RiskLevel: riskLvl,
			RawStatus: rawSt,
			Detail:    detail,
			Advice:    advice,
		})

		switch rawSt {
		case "OK":
			okCnt++
		case "PART":
			partCnt++
			warnCnt++
		case "FAIL":
			failCnt++
			if level == "CRIT" {
				critCnt++
			} else {
				warnCnt++
			}
		case "MANUAL":
			manualCnt++
		case "NA":
			naCnt++
		case "NOPERM":
			nopermCnt++
		}
	}

	// 与 linux_compliance_check.sh 保持一致的合规率计算方式：
	// 有效基线项 = 总数 - 不适用 - 无法检测；部分合规按 50% 计入合规率
	totalChecks := len(checks)
	eff := totalChecks - naCnt - nopermCnt
	if eff < 1 {
		eff = 1
	}
	score := (okCnt*100 + partCnt*50) / eff
	if score < 0 {
		score = 0
	}
	if score > 100 {
		score = 100
	}

	overall := "OK"
	if critCnt > 0 {
		overall = "CRIT"
	} else if warnCnt > 0 {
		overall = "WARN"
	}

	hostname := sysKV["HOSTNAME"]
	if hostname == "" {
		hostname = h.Name
	}
	cores := parseInt(sysKV["CPU_CORES"], 0)
	memTotalMB := parseInt(sysKV["MEM_TOTAL_MB"], 0)
	upDays := sysKV["UP_DAYS"]
	uptimeStr := ""
	if upDays != "" && upDays != "未知" {
		uptimeStr = upDays + " 天"
	}

	details := map[string]any{
		"standard":       "GB/T 22239-2019",
		"os_id":          sysKV["OS_ID"],
		"os_ver":         sysKV["OS_VER"],
		"ips":            sysKV["IPS"],
		"is_root":        sysKV["IS_ROOT"] == "1",
		"can_shadow":     sysKV["CAN_SHADOW"] == "1",
		"script_version": sysKV["SCRIPT_VERSION"],
		"part_cnt":       partCnt,
		"fail_cnt":       failCnt,
		"manual_cnt":     manualCnt,
		"na_cnt":         naCnt,
		"noperm_cnt":     nopermCnt,
	}

	return HostResult{
		Key:         fmt.Sprintf("%s:%d", h.IP, h.Port),
		HostID:      h.ID,
		Group:       h.Group,
		Name:        h.Name,
		IP:          h.IP,
		Port:        h.Port,
		Status:      overall,
		Reachable:   true,
		LatencyMS:   latencyMS,
		Fingerprint: fp,
		Score:       score,
		CritCnt:     critCnt,
		WarnCnt:     warnCnt,
		OkCnt:       okCnt,
		PartCnt:     partCnt,
		FailCnt:     failCnt,
		ManualCnt:   manualCnt,
		NACnt:       naCnt,
		NoPermCnt:   nopermCnt,
		Sys: SysInfo{
			Hostname: hostname,
			OS:       sysKV["OS"],
			Kernel:   sysKV["KERNEL"],
			Arch:     sysKV["ARCH"],
			Uptime:   uptimeStr,
			CPUCores: cores,
		},
		Metrics: Metrics{
			MemTotalMB: memTotalMB,
		},
		Disks:   []DiskInfo{},
		Checks:  checks,
		Details: details,
	}
}
