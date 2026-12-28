package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// ---------------------- 远端 rsyslog 采集脚本（由原 AIOps 主项目分离） ----------------------

const remoteRsyslogInspectScript = `
export LC_ALL=C
SUDO=""
if [ "$(id -u)" -ne 0 ] && sudo -n true 2>/dev/null; then
    SUDO="sudo -n"
fi
echo "===RSYSLOG_SVC==="
echo "rsyslog=$(systemctl is-active rsyslog 2>/dev/null || service rsyslog status >/dev/null 2>&1 && echo active || echo inactive)"
echo "journald=$(systemctl is-active systemd-journald 2>/dev/null)"
echo "rsyslog_remote=$(grep -Eh '^[[:space:]]*(\*\.\*|[^#].*@@?)' /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null | grep -E '@@?[0-9A-Za-z._:-]+' | head -n 5 | tr '\n' ';')"
echo "var_log_size=$($SUDO du -sh /var/log 2>/dev/null | awk '{print $1}')"
echo "===RECENT_LOG==="
if [ -r /var/log/syslog ]; then
    $SUDO tail -n 10 /var/log/syslog 2>/dev/null
elif [ -r /var/log/messages ]; then
    $SUDO tail -n 10 /var/log/messages 2>/dev/null
else
    $SUDO journalctl -n 10 --no-pager 2>/dev/null
fi
echo "===END==="
`

func buildPullLogsScript(source string, lines int) string {
	if lines <= 0 || lines > 1000 {
		lines = 100
	}
	var cmd string
	switch source {
	case "auth":
		cmd = fmt.Sprintf(`if [ -r /var/log/auth.log ]; then $SUDO tail -n %d /var/log/auth.log 2>/dev/null; elif [ -r /var/log/secure ]; then $SUDO tail -n %d /var/log/secure 2>/dev/null; else $SUDO journalctl -u ssh -u sshd -n %d --no-pager 2>/dev/null; fi`, lines, lines, lines)
	case "journal-err":
		cmd = fmt.Sprintf(`$SUDO journalctl -p err -n %d --no-pager 2>/dev/null`, lines)
	case "kern":
		cmd = fmt.Sprintf(`if [ -r /var/log/kern.log ]; then $SUDO tail -n %d /var/log/kern.log 2>/dev/null; else $SUDO dmesg -T 2>/dev/null | tail -n %d; fi`, lines, lines)
	default: // syslog / messages
		cmd = fmt.Sprintf(`if [ -r /var/log/syslog ]; then $SUDO tail -n %d /var/log/syslog 2>/dev/null; elif [ -r /var/log/messages ]; then $SUDO tail -n %d /var/log/messages 2>/dev/null; else $SUDO journalctl -n %d --no-pager 2>/dev/null; fi`, lines, lines, lines)
	}
	return fmt.Sprintf(`
export LC_ALL=C
SUDO=""
if [ "$(id -u)" -ne 0 ] && sudo -n true 2>/dev/null; then
    SUDO="sudo -n"
fi
%s
`, cmd)
}

var reValidHostPortTarget = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func buildConfigureForwardScript(targetHost string, port int, protocol string) (string, error) {
	targetHost = strings.TrimSpace(targetHost)
	if targetHost == "" || !reValidHostPortTarget.MatchString(targetHost) {
		return "", errors.New("日志服务器地址格式无效（仅支持 IP 或合法域名）")
	}
	if port <= 0 || port > 65535 {
		port = 514
	}
	prefix := "@@" // TCP
	if strings.ToLower(strings.TrimSpace(protocol)) == "udp" {
		prefix = "@"
	}
	rule := fmt.Sprintf("*.* %s%s:%d", prefix, targetHost, port)
	return fmt.Sprintf(`
set -e
SUDO=""
if [ "$(id -u)" -ne 0 ]; then
    if sudo -n true 2>/dev/null; then
        SUDO="sudo -n"
    else
        echo "NEED_SUDO" >&2
        exit 1
    fi
fi
$SUDO mkdir -p /etc/rsyslog.d
printf '%%s\n' '# Managed by aiLogs smart log service' '%s' | $SUDO tee /etc/rsyslog.d/99-ailogs-forward.conf >/dev/null
if command -v rsyslogd >/dev/null 2>&1; then
    $SUDO rsyslogd -N1 >/dev/null 2>&1 || true
fi
$SUDO systemctl enable --now rsyslog 2>/dev/null || true
$SUDO systemctl restart rsyslog 2>/dev/null || $SUDO service rsyslog restart 2>/dev/null || true
echo "CONFIGURED:%s"
`, rule, rule), nil
}

// ParseRemoteInspectOutput 解析远端 rsyslog 采集输出。
func ParseRemoteInspectOutput(raw string) (rsyslogState, journaldState, remoteRules, varLogSize, preview string, forwardOK bool) {
	sections := map[string][]string{}
	cur := ""
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "===") && strings.HasSuffix(trim, "===") && len(trim) > 6 {
			cur = strings.Trim(trim, "=")
			continue
		}
		if cur != "" {
			sections[cur] = append(sections[cur], line)
		}
	}
	kv := map[string]string{}
	for _, line := range sections["RSYSLOG_SVC"] {
		if idx := strings.Index(line, "="); idx > 0 {
			kv[strings.TrimSpace(line[:idx])] = strings.TrimSpace(line[idx+1:])
		}
	}
	rsyslogState = kv["rsyslog"]
	if rsyslogState == "" {
		rsyslogState = "unknown"
	}
	journaldState = kv["journald"]
	if journaldState == "" {
		journaldState = "unknown"
	}
	remoteRules = strings.Trim(strings.TrimSpace(kv["rsyslog_remote"]), ";")
	varLogSize = kv["var_log_size"]
	forwardOK = remoteRules != ""
	var prevLines []string
	for _, l := range sections["RECENT_LOG"] {
		if strings.TrimSpace(l) != "" {
			prevLines = append(prevLines, l)
		}
	}
	preview = strings.Join(prevLines, "\n")
	return
}

// ---------------------- SSH 客户端连接与执行 ----------------------

func buildSSHConfig(h Host, timeout time.Duration) (*ssh.ClientConfig, error) {
	var auths []ssh.AuthMethod
	switch h.AuthType {
	case "password":
		if h.Secret == "" {
			return nil, errors.New("未填写 SSH 密码")
		}
		auths = append(auths, ssh.Password(h.Secret))
	case "key_text":
		if strings.TrimSpace(h.Secret) == "" {
			return nil, errors.New("未填写 SSH 私钥内容")
		}
		signer, err := parsePrivateKey([]byte(h.Secret), h.Passphrase)
		if err != nil {
			return nil, fmt.Errorf("解析私钥失败: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	default: // key_file
		if strings.TrimSpace(h.Secret) == "" {
			return nil, errors.New("未指定 SSH 私钥路径")
		}
		keyBytes, err := os.ReadFile(strings.TrimSpace(h.Secret))
		if err != nil {
			return nil, fmt.Errorf("读取私钥文件失败: %w", err)
		}
		signer, err := parsePrivateKey(keyBytes, h.Passphrase)
		if err != nil {
			return nil, fmt.Errorf("解析私钥文件失败: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	}
	return &ssh.ClientConfig{
		User:            h.User,
		Auth:            auths,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         timeout,
	}, nil
}

func parsePrivateKey(pemBytes []byte, passphrase string) (ssh.Signer, error) {
	if strings.TrimSpace(passphrase) != "" {
		return ssh.ParsePrivateKeyWithPassphrase(pemBytes, []byte(passphrase))
	}
	return ssh.ParsePrivateKey(pemBytes)
}

func dialHostSSH(h Host, jump *Host, timeout time.Duration) (*ssh.Client, func(), error) {
	cfg, err := buildSSHConfig(h, timeout)
	if err != nil {
		return nil, nil, err
	}
	targetAddr := net.JoinHostPort(h.IP, strconv.Itoa(h.Port))
	if jump == nil {
		c, err := ssh.Dial("tcp", targetAddr, cfg)
		if err != nil {
			return nil, nil, err
		}
		return c, func() { _ = c.Close() }, nil
	}
	jCfg, err := buildSSHConfig(*jump, timeout)
	if err != nil {
		return nil, nil, fmt.Errorf("跳板机认证配置错误: %w", err)
	}
	jAddr := net.JoinHostPort(jump.IP, strconv.Itoa(jump.Port))
	jClient, err := ssh.Dial("tcp", jAddr, jCfg)
	if err != nil {
		return nil, nil, fmt.Errorf("连接跳板机失败: %w", err)
	}
	conn, err := jClient.Dial("tcp", targetAddr)
	if err != nil {
		_ = jClient.Close()
		return nil, nil, fmt.Errorf("通过跳板机连接目标主机失败: %w", err)
	}
	ncc, chans, reqs, err := ssh.NewClientConn(conn, targetAddr, cfg)
	if err != nil {
		_ = conn.Close()
		_ = jClient.Close()
		return nil, nil, err
	}
	c := ssh.NewClient(ncc, chans, reqs)
	return c, func() {
		_ = c.Close()
		_ = jClient.Close()
	}, nil
}

func runSSHCommand(h Host, jump *Host, timeout time.Duration, script string) (string, string, error) {
	client, cleanup, err := dialHostSSH(h, jump, timeout)
	if err != nil {
		return "", "", err
	}
	defer cleanup()

	sess, err := client.NewSession()
	if err != nil {
		return "", "", err
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	err = sess.Run(script)
	return stdout.String(), stderr.String(), err
}

func parseHostsCSV(csvText string) ([]Host, error) {
	reader := csv.NewReader(strings.NewReader(strings.TrimSpace(csvText)))
	reader.FieldsPerRecord = -1
	rows, err := reader.ReadAll()
	if err != nil {
		return nil, err
	}
	var hosts []Host
	for idx, cols := range rows {
		if len(cols) < 2 {
			continue
		}
		c0 := strings.TrimSpace(cols[0])
		if idx == 0 && (strings.EqualFold(c0, "group") || c0 == "分组") {
			continue
		}
		get := func(i int) string {
			if i < len(cols) {
				return strings.TrimSpace(cols[i])
			}
			return ""
		}
		port, _ := strconv.Atoi(get(3))
		if port <= 0 {
			port = 22
		}
		h := Host{
			Group:    get(0),
			Name:     get(1),
			IP:       get(2),
			Port:     port,
			User:     get(4),
			AuthType: get(5),
			Secret:   get(6),
			Note:     get(7),
		}
		if h.IP == "" {
			continue
		}
		if h.Name == "" {
			h.Name = h.IP
		}
		if h.User == "" {
			h.User = "sysadmin"
		}
		if h.AuthType == "" {
			h.AuthType = "password"
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}
