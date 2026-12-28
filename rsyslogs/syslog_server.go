package main

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---------------------- RFC 3164 / RFC 5424 Syslog 解析 ----------------------

var severityNames = []string{
	"EMERG", "ALERT", "CRIT", "ERR", "WARN", "NOTICE", "INFO", "DEBUG",
}

var facilityNames = []string{
	"kern", "user", "mail", "daemon", "auth", "syslog", "lpr", "news",
	"uucp", "cron", "authpriv", "ftp", "ntp", "security", "console", "solaris-cron",
	"local0", "local1", "local2", "local3", "local4", "local5", "local6", "local7",
}

func severityLabel(sev int) string {
	if sev >= 0 && sev < len(severityNames) {
		return severityNames[sev]
	}
	return "INFO"
}

func facilityLabel(fac int) string {
	if fac >= 0 && fac < len(facilityNames) {
		return facilityNames[fac]
	}
	return fmt.Sprintf("fac%d", fac)
}

var (
	rePRI     = regexp.MustCompile(`^<(\d{1,3})>(.*)$`)
	reRFC5424 = regexp.MustCompile(`^(\d+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(\S+|\[.*?\])\s*(.*)$`)
	reRFC3164 = regexp.MustCompile(`^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$`)
	reISO3164 = regexp.MustCompile(`^(\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+(\S+)\s+([^\s:\[]+)(?:\[(\d+)\])?:\s*(.*)$`)
)

// ParseSyslogLine 解析单条 RFC 3164 / RFC 5424 / 常规 Linux syslog 行。
func ParseSyslogLine(rawLine, sourceIP, protocol string) LogEntry {
	raw := strings.TrimRight(rawLine, "\r\n\x00")
	nowStr := time.Now().Format("2006-01-02 15:04:05")
	entry := LogEntry{
		ReceivedAt: nowStr,
		LogTime:    nowStr,
		SourceIP:   sourceIP,
		Hostname:   sourceIP,
		Protocol:   protocol,
		Facility:   1,
		FacName:    "user",
		Severity:   6,
		SevName:    "INFO",
		Message:    raw,
		Raw:        raw,
	}

	body := strings.TrimSpace(raw)
	if m := rePRI.FindStringSubmatch(body); len(m) == 3 {
		pri, err := strconv.Atoi(m[1])
		if err == nil && pri >= 0 && pri <= 191 {
			entry.Facility = pri / 8
			entry.Severity = pri % 8
			entry.FacName = facilityLabel(entry.Facility)
			entry.SevName = severityLabel(entry.Severity)
		}
		body = strings.TrimSpace(m[2])
	}

	// RFC 5424: VERSION TIMESTAMP HOSTNAME APP-NAME PROCID MSGID SD MSG
	if m := reRFC5424.FindStringSubmatch(body); len(m) == 9 {
		if m[2] != "-" {
			entry.LogTime = m[2]
		}
		if m[3] != "-" {
			entry.Hostname = m[3]
		}
		if m[4] != "-" {
			entry.AppName = m[4]
		}
		if m[5] != "-" {
			entry.PID = m[5]
		}
		entry.Message = strings.TrimSpace(m[8])
		return entry
	}

	// ISO 时间戳格式（现代 rsyslog 默认格式）
	if m := reISO3164.FindStringSubmatch(body); len(m) == 6 {
		entry.LogTime = m[1]
		entry.Hostname = m[2]
		entry.AppName = m[3]
		entry.PID = m[4]
		entry.Message = strings.TrimSpace(m[5])
		inferSeverityIfDefault(&entry)
		return entry
	}

	// RFC 3164 传统格式
	if m := reRFC3164.FindStringSubmatch(body); len(m) == 6 {
		entry.LogTime = m[1]
		entry.Hostname = m[2]
		entry.AppName = m[3]
		entry.PID = m[4]
		entry.Message = strings.TrimSpace(m[5])
		inferSeverityIfDefault(&entry)
		return entry
	}

	entry.Message = body
	inferSeverityIfDefault(&entry)
	return entry
}

func inferSeverityIfDefault(entry *LogEntry) {
	if entry.Severity != 6 || strings.HasPrefix(strings.TrimSpace(entry.Raw), "<") {
		return
	}
	low := strings.ToLower(entry.Message)
	switch {
	case strings.Contains(low, "kernel panic") || strings.Contains(low, "emerg"):
		entry.Severity = 0
	case strings.Contains(low, "oom-killer") || strings.Contains(low, "out of memory") || strings.Contains(low, "critical") || strings.Contains(low, "fatal"):
		entry.Severity = 2
	case strings.Contains(low, "error") || strings.Contains(low, "failed") || strings.Contains(low, "segfault") || strings.Contains(low, "i/o error"):
		entry.Severity = 3
	case strings.Contains(low, "warn") || strings.Contains(low, "invalid user") || strings.Contains(low, "denied"):
		entry.Severity = 4
	}
	entry.SevName = severityLabel(entry.Severity)
}

// ---------------------- 本地 Rsyslog 514 服务（UDP + TCP） ----------------------

type SyslogServiceStatus struct {
	Running       bool   `json:"running"`
	UDPRunning    bool   `json:"udp_running"`
	TCPRunning    bool   `json:"tcp_running"`
	UDPAddr       string `json:"udp_addr"`
	TCPAddr       string `json:"tcp_addr"`
	StartedAt     string `json:"started_at"`
	ReceivedCount int64  `json:"received_count"`
	UDPError      string `json:"udp_error"`
	TCPError      string `json:"tcp_error"`
	ArchiveDir    string `json:"archive_dir"`
	ArchiveToFile bool   `json:"archive_to_file"`
}

type SyslogReceiver struct {
	store     *SQLStore
	mu        sync.Mutex
	archiveMu sync.Mutex

	udpConn     *net.UDPConn
	tcpListener net.Listener
	stopCh      chan struct{}
	wg          sync.WaitGroup

	running    bool
	udpRunning bool
	tcpRunning bool
	udpAddr    string
	tcpAddr    string
	startedAt  string
	udpErr     string
	tcpErr     string
	received   atomic.Int64
	cfg        SyslogConfig
}

func newSyslogReceiver(store *SQLStore) *SyslogReceiver {
	return &SyslogReceiver{
		store: store,
		cfg:   store.GetSyslogConfig(),
	}
}

func (r *SyslogReceiver) Status() SyslogServiceStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	return SyslogServiceStatus{
		Running:       r.running,
		UDPRunning:    r.udpRunning,
		TCPRunning:    r.tcpRunning,
		UDPAddr:       r.udpAddr,
		TCPAddr:       r.tcpAddr,
		StartedAt:     r.startedAt,
		ReceivedCount: r.received.Load(),
		UDPError:      r.udpErr,
		TCPError:      r.tcpErr,
		ArchiveDir:    r.cfg.ArchiveDir,
		ArchiveToFile: r.cfg.ArchiveToFile,
	}
}

func (r *SyslogReceiver) Start(cfg SyslogConfig) error {
	r.Stop()

	r.mu.Lock()
	r.cfg = cfg
	r.udpErr = ""
	r.tcpErr = ""
	r.udpAddr = ""
	r.tcpAddr = ""
	r.stopCh = make(chan struct{})
	stopCh := r.stopCh

	if !cfg.EnableUDP && !cfg.EnableTCP {
		r.mu.Unlock()
		return errors.New("请至少启用 UDP 或 TCP 监听协议")
	}

	if cfg.ArchiveToFile && cfg.ArchiveDir != "" {
		_ = os.MkdirAll(cfg.ArchiveDir, 0o755)
	}

	if cfg.EnableUDP {
		addrStr := fmt.Sprintf("%s:%d", cfg.BindAddr, cfg.UDPPort)
		udpAddr, err := net.ResolveUDPAddr("udp", addrStr)
		if err != nil {
			r.udpErr = err.Error()
		} else {
			conn, err := net.ListenUDP("udp", udpAddr)
			if err != nil {
				r.udpErr = formatBindError("UDP", cfg.UDPPort, err)
			} else {
				r.udpConn = conn
				r.udpRunning = true
				r.udpAddr = conn.LocalAddr().String()
				r.wg.Add(1)
				go r.serveUDP(conn, stopCh)
			}
		}
	}

	if cfg.EnableTCP {
		addrStr := fmt.Sprintf("%s:%d", cfg.BindAddr, cfg.TCPPort)
		ln, err := net.Listen("tcp", addrStr)
		if err != nil {
			r.tcpErr = formatBindError("TCP", cfg.TCPPort, err)
		} else {
			r.tcpListener = ln
			r.tcpRunning = true
			r.tcpAddr = ln.Addr().String()
			r.wg.Add(1)
			go r.serveTCP(ln, stopCh)
		}
	}

	r.running = r.udpRunning || r.tcpRunning
	if r.running {
		r.startedAt = time.Now().Format("2006-01-02 15:04:05")
	}
	udpErr, tcpErr := r.udpErr, r.tcpErr
	running := r.running
	r.mu.Unlock()

	if !running {
		var errs []string
		if udpErr != "" {
			errs = append(errs, udpErr)
		}
		if tcpErr != "" {
			errs = append(errs, tcpErr)
		}
		return errors.New(strings.Join(errs, "；"))
	}
	return nil
}

func formatBindError(proto string, port int, err error) string {
	msg := err.Error()
	if port < 1024 && (strings.Contains(strings.ToLower(msg), "permission denied") || strings.Contains(strings.ToLower(msg), "access is denied")) {
		return fmt.Sprintf("%s %d 端口绑定权限不足（特权端口需管理员/root 权限，或在设置中改用 1514 等非特权端口）: %s", proto, port, msg)
	}
	return fmt.Sprintf("%s %d 监听失败: %s", proto, port, msg)
}

func (r *SyslogReceiver) Stop() {
	r.mu.Lock()
	if !r.running && r.udpConn == nil && r.tcpListener == nil {
		r.mu.Unlock()
		return
	}
	if r.stopCh != nil {
		select {
		case <-r.stopCh:
		default:
			close(r.stopCh)
		}
	}
	if r.udpConn != nil {
		_ = r.udpConn.Close()
		r.udpConn = nil
	}
	if r.tcpListener != nil {
		_ = r.tcpListener.Close()
		r.tcpListener = nil
	}
	r.running = false
	r.udpRunning = false
	r.tcpRunning = false
	r.mu.Unlock()

	r.wg.Wait()
}

func (r *SyslogReceiver) serveUDP(conn *net.UDPConn, stopCh chan struct{}) {
	defer r.wg.Done()
	buf := make([]byte, 65535)
	for {
		n, addr, err := conn.ReadFromUDP(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				return
			}
		}
		if n <= 0 {
			continue
		}
		srcIP := ""
		if addr != nil {
			srcIP = addr.IP.String()
		}
		payload := string(buf[:n])
		for _, line := range strings.Split(payload, "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			r.ingestLine(line, srcIP, "udp")
		}
	}
}

func (r *SyslogReceiver) serveTCP(ln net.Listener, stopCh chan struct{}) {
	defer r.wg.Done()
	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-stopCh:
				return
			default:
				return
			}
		}
		r.wg.Add(1)
		go r.handleTCPConn(conn, stopCh)
	}
}

func (r *SyslogReceiver) handleTCPConn(conn net.Conn, stopCh chan struct{}) {
	defer r.wg.Done()
	defer conn.Close()
	srcIP := ""
	if host, _, err := net.SplitHostPort(conn.RemoteAddr().String()); err == nil {
		srcIP = host
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-stopCh:
			_ = conn.Close()
		case <-done:
		}
	}()

	scanner := bufio.NewScanner(conn)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		r.ingestLine(line, srcIP, "tcp")
	}
}

func (r *SyslogReceiver) ingestLine(rawLine, sourceIP, protocol string) {
	entry := ParseSyslogLine(rawLine, sourceIP, protocol)
	if _, err := r.store.InsertLog(entry); err == nil {
		r.received.Add(1)
	}
	r.archiveEntry(entry)
}

func (r *SyslogReceiver) archiveEntry(entry LogEntry) {
	r.mu.Lock()
	archiveOn := r.cfg.ArchiveToFile
	archiveDir := r.cfg.ArchiveDir
	r.mu.Unlock()
	if !archiveOn || strings.TrimSpace(archiveDir) == "" {
		return
	}
	r.archiveMu.Lock()
	defer r.archiveMu.Unlock()
	if err := os.MkdirAll(archiveDir, 0o755); err != nil {
		return
	}
	day := time.Now().Format("2006-01-02")
	filePath := filepath.Join(archiveDir, fmt.Sprintf("syslog-%s.log", day))
	f, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	line := fmt.Sprintf("[%s] [%s] [%s] %s %s: %s\n",
		entry.ReceivedAt, entry.Protocol, entry.SevName, entry.Hostname, entry.AppName, entry.Message)
	_, _ = f.WriteString(line)
}

// SendTestSyslog 向当前已启动的本地 UDP 或 TCP 端口发送测试 Syslog 数据包，用于自检 514 接收链路。
func (r *SyslogReceiver) SendTestSyslog(protocol, message string) error {
	st := r.Status()
	if !st.Running {
		return errors.New("本地 Rsyslog 服务尚未启动")
	}
	if strings.TrimSpace(message) == "" {
		message = "aiLogs 514 端口本地 Rsyslog 服务自检消息"
	}
	nowRFC := time.Now().Format(time.Stamp)
	payload := fmt.Sprintf("<134>%s localhost ailogs-selftest[514]: %s\n", nowRFC, message)

	if protocol == "tcp" || (!st.UDPRunning && st.TCPRunning) {
		if !st.TCPRunning {
			return errors.New("TCP 监听未启动")
		}
		target := replaceAnyHostWithLoopback(st.TCPAddr)
		conn, err := net.DialTimeout("tcp", target, 3*time.Second)
		if err != nil {
			return err
		}
		defer conn.Close()
		_, err = conn.Write([]byte(payload))
		return err
	}
	if !st.UDPRunning {
		return errors.New("UDP 监听未启动")
	}
	target := replaceAnyHostWithLoopback(st.UDPAddr)
	conn, err := net.DialTimeout("udp", target, 3*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = conn.Write([]byte(payload))
	return err
}

func replaceAnyHostWithLoopback(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		host = "127.0.0.1"
	}
	return net.JoinHostPort(host, port)
}
