package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

// ---------------------- 数据结构 ----------------------

type Host struct {
	ID          string `json:"id"`
	Group       string `json:"group"`
	Name        string `json:"name"`
	IP          string `json:"ip"`
	Port        int    `json:"port"`
	User        string `json:"user"`
	AuthType    string `json:"auth_type"` // key_file | key_text | password
	Secret      string `json:"secret"`
	Passphrase  string `json:"passphrase"`
	JumpID      string `json:"jump_id"`
	Note        string `json:"note"`
	LastCollect string `json:"last_collect"`
}

type SafeHost struct {
	ID            string `json:"id"`
	Group         string `json:"group"`
	Name          string `json:"name"`
	IP            string `json:"ip"`
	Port          int    `json:"port"`
	User          string `json:"user"`
	AuthType      string `json:"auth_type"`
	KeyPath       string `json:"key_path"`
	HasSecret     bool   `json:"has_secret"`
	HasPassphrase bool   `json:"has_passphrase"`
	JumpID        string `json:"jump_id"`
	Note          string `json:"note"`
	LastCollect   string `json:"last_collect"`
}

func toSafeHost(h Host) SafeHost {
	sh := SafeHost{
		ID:            h.ID,
		Group:         h.Group,
		Name:          h.Name,
		IP:            h.IP,
		Port:          h.Port,
		User:          h.User,
		AuthType:      h.AuthType,
		HasSecret:     h.Secret != "",
		HasPassphrase: h.Passphrase != "",
		JumpID:        h.JumpID,
		Note:          h.Note,
		LastCollect:   h.LastCollect,
	}
	if h.AuthType == "key_file" {
		sh.KeyPath = h.Secret
	}
	return sh
}

type SyslogConfig struct {
	BindAddr      string `json:"bind_addr"`      // 默认 0.0.0.0
	EnableUDP     bool   `json:"enable_udp"`     // 默认 true
	UDPPort       int    `json:"udp_port"`       // 默认 514
	EnableTCP     bool   `json:"enable_tcp"`     // 默认 true
	TCPPort       int    `json:"tcp_port"`       // 默认 514
	AutoStart     bool   `json:"auto_start"`     // 启动软件时自动启动本地 514 服务
	ArchiveToFile bool   `json:"archive_to_file"` // 是否同步落盘保存至本地按日切分 .log 文件
	ArchiveDir    string `json:"archive_dir"`    // 本地日志保存目录
	RetentionDays int    `json:"retention_days"` // 数据库保留天数
	MaxLogs       int    `json:"max_logs"`       // 数据库最大保留条数
	SSHTimeoutSec int    `json:"ssh_timeout_sec"`
}

func defaultSyslogConfig(baseDir string) SyslogConfig {
	return SyslogConfig{
		BindAddr:      "0.0.0.0",
		EnableUDP:     true,
		UDPPort:       514,
		EnableTCP:     true,
		TCPPort:       514,
		AutoStart:     true,
		ArchiveToFile: true,
		ArchiveDir:    filepath.Join(baseDir, "logs"),
		RetentionDays: 30,
		MaxLogs:       200000,
		SSHTimeoutSec: 15,
	}
}

type LogEntry struct {
	ID         int64  `json:"id"`
	ReceivedAt string `json:"received_at"`
	LogTime    string `json:"log_time"`
	SourceIP   string `json:"source_ip"`
	Hostname   string `json:"hostname"`
	Protocol   string `json:"protocol"` // udp | tcp | ssh-pull | test
	Facility   int    `json:"facility"`
	FacName    string `json:"fac_name"`
	Severity   int    `json:"severity"` // 0..7
	SevName    string `json:"sev_name"` // EMERG..DEBUG
	AppName    string `json:"app_name"`
	PID        string `json:"pid"`
	Message    string `json:"message"`
	Raw        string `json:"raw"`
}

type LogFilter struct {
	Query    string `json:"query"`
	SourceIP string `json:"source_ip"`
	Hostname string `json:"hostname"`
	AppName  string `json:"app_name"`
	Protocol string `json:"protocol"`
	Severity int    `json:"severity"` // -1 表示全部；0..7 表示精确或 <=
	MaxSev   int    `json:"max_sev"`  // >=0 时过滤 severity <= max_sev
	FromTime string `json:"from_time"`
	ToTime   string `json:"to_time"`
	Page     int    `json:"page"`
	PageSize int    `json:"page_size"`
}

type LogStats struct {
	Total       int64            `json:"total"`
	TodayCount  int64            `json:"today_count"`
	ErrorCount  int64            `json:"error_count"` // severity <= 3
	WarnCount   int64            `json:"warn_count"`  // severity == 4
	SourceHosts int64            `json:"source_hosts"`
	BySeverity  map[string]int64 `json:"by_severity"`
	TopHosts    []HostLogCount   `json:"top_hosts"`
}

type HostLogCount struct {
	Host  string `json:"host"`
	Count int64  `json:"count"`
}

type RemoteCheckRecord struct {
	ID            string `json:"id"`
	CheckedAt     string `json:"checked_at"`
	HostID        string `json:"host_id"`
	HostName      string `json:"host_name"`
	HostIP        string `json:"host_ip"`
	Reachable     bool   `json:"reachable"`
	Error         string `json:"error"`
	RsyslogState  string `json:"rsyslog_state"`
	JournaldState string `json:"journald_state"`
	RemoteRules   string `json:"remote_rules"`
	ForwardOK     bool   `json:"forward_ok"`
	VarLogSize    string `json:"var_log_size"`
	RecentPreview string `json:"recent_preview"`
}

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

type LogFinding struct {
	Category   string `json:"category"`
	Severity   string `json:"severity"` // CRIT | WARN | INFO
	Count      int    `json:"count"`
	Title      string `json:"title"`
	Detail     string `json:"detail"`
	RootCause  string `json:"root_cause"`
	Suggestion string `json:"suggestion"`
	Command    string `json:"command"`
}

type AIAnalysisRecord struct {
	ID         string       `json:"id"`
	CreatedAt  string       `json:"created_at"`
	LogCount   int          `json:"log_count"`
	LogIDs     []int64      `json:"log_ids"`
	Question   string       `json:"question"`
	Mode       string       `json:"mode"` // llm | offline
	Model      string       `json:"model"`
	RiskLevel  string       `json:"risk_level"` // HIGH | MEDIUM | LOW | NORMAL
	Summary    string       `json:"summary"`
	Findings   []LogFinding `json:"findings"`
	Markdown   string       `json:"markdown"`
	DurationMs int64        `json:"duration_ms"`
}

func newID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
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

// ---------------------- AES-256-GCM 凭据加密 ----------------------

type Crypto struct {
	key    []byte
	keySrc string
}

func newCrypto(dbPath string) (*Crypto, error) {
	if env := strings.TrimSpace(os.Getenv("AILOGS_KEY")); env != "" {
		key, err := hex.DecodeString(env)
		if err != nil || len(key) != 32 {
			return nil, errors.New("环境变量 AILOGS_KEY 必须是 64 位 hex 字符串（32 字节）")
		}
		return &Crypto{key: key, keySrc: "环境变量 AILOGS_KEY"}, nil
	}
	keyPath := filepath.Join(filepath.Dir(dbPath), "ailogs.key")
	if data, err := os.ReadFile(keyPath); err == nil {
		key, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err == nil && len(key) == 32 {
			return &Crypto{key: key, keySrc: keyPath}, nil
		}
	}
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, err
	}
	_ = os.WriteFile(keyPath, []byte(hex.EncodeToString(key)), 0o600)
	return &Crypto{key: key, keySrc: keyPath}, nil
}

func (c *Crypto) Encrypt(plain string) string {
	if plain == "" {
		return ""
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return plain
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return plain
	}
	nonce := make([]byte, gcm.NonceSize())
	_, _ = io.ReadFull(rand.Reader, nonce)
	ct := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return "enc:" + base64.StdEncoding.EncodeToString(ct)
}

func (c *Crypto) Decrypt(enc string) string {
	if enc == "" || !strings.HasPrefix(enc, "enc:") {
		return enc
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, "enc:"))
	if err != nil {
		return ""
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return ""
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil || len(raw) < gcm.NonceSize() {
		return ""
	}
	nonce, ct := raw[:gcm.NonceSize()], raw[gcm.NonceSize():]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return ""
	}
	return string(plain)
}

// ---------------------- SQLite 存储层 ----------------------

type SQLStore struct {
	db      *sql.DB
	dbPath  string
	baseDir string
	crypto  *Crypto
	mu      sync.Mutex
}

func openSQLStore(path string) (*SQLStore, error) {
	absPath, err := filepath.Abs(path)
	if err != nil {
		absPath = path
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o755); err != nil {
		return nil, err
	}
	cry, err := newCrypto(absPath)
	if err != nil {
		return nil, err
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)", absPath)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	st := &SQLStore{
		db:      db,
		dbPath:  absPath,
		baseDir: filepath.Dir(absPath),
		crypto:  cry,
	}
	if err := st.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return st, nil
}

func (s *SQLStore) Close() {
	if s.db != nil {
		_, _ = s.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		_ = s.db.Close()
	}
}

func (s *SQLStore) initSchema() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS hosts (
			id TEXT PRIMARY KEY,
			grp TEXT DEFAULT '默认分组',
			name TEXT,
			ip TEXT,
			port INTEGER DEFAULT 22,
			user_name TEXT DEFAULT 'sysadmin',
			auth_type TEXT DEFAULT 'key_file',
			secret TEXT DEFAULT '',
			passphrase TEXT DEFAULT '',
			jump_id TEXT DEFAULT '',
			note TEXT DEFAULT '',
			last_collect TEXT DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS logs (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			received_at TEXT NOT NULL,
			log_time TEXT DEFAULT '',
			source_ip TEXT DEFAULT '',
			hostname TEXT DEFAULT '',
			protocol TEXT DEFAULT 'udp',
			facility INTEGER DEFAULT 1,
			fac_name TEXT DEFAULT 'user',
			severity INTEGER DEFAULT 6,
			sev_name TEXT DEFAULT 'INFO',
			app_name TEXT DEFAULT '',
			pid TEXT DEFAULT '',
			message TEXT DEFAULT '',
			raw TEXT DEFAULT ''
		)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_received ON logs(received_at DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_sev ON logs(severity)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_src ON logs(source_ip)`,
		`CREATE INDEX IF NOT EXISTS idx_logs_host ON logs(hostname)`,
		`CREATE TABLE IF NOT EXISTS remote_checks (
			id TEXT PRIMARY KEY,
			checked_at TEXT,
			host_id TEXT,
			host_name TEXT,
			host_ip TEXT,
			reachable INTEGER,
			error TEXT,
			rsyslog_state TEXT,
			journald_state TEXT,
			remote_rules TEXT,
			forward_ok INTEGER,
			var_log_size TEXT,
			recent_preview TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS ai_analyses (
			id TEXT PRIMARY KEY,
			created_at TEXT,
			log_count INTEGER,
			log_ids_json TEXT,
			question TEXT,
			mode TEXT,
			model TEXT,
			risk_level TEXT,
			summary TEXT,
			findings_json TEXT,
			markdown TEXT,
			duration_ms INTEGER DEFAULT 0
		)`,
	}
	for _, st := range stmts {
		if _, err := s.db.Exec(st); err != nil {
			return err
		}
	}
	return nil
}

func (s *SQLStore) getSetting(key string) string {
	var v string
	_ = s.db.QueryRow(`SELECT value FROM settings WHERE key = ?`, key).Scan(&v)
	return v
}

func (s *SQLStore) SetSetting(key, value string) {
	_, _ = s.db.Exec(`INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value`, key, value)
}

func (s *SQLStore) GetSyslogConfig() SyslogConfig {
	cfg := defaultSyslogConfig(s.baseDir)
	if raw := s.getSetting("syslog_config"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
	if cfg.BindAddr == "" {
		cfg.BindAddr = "0.0.0.0"
	}
	if cfg.UDPPort <= 0 || cfg.UDPPort > 65535 {
		cfg.UDPPort = 514
	}
	if cfg.TCPPort <= 0 || cfg.TCPPort > 65535 {
		cfg.TCPPort = 514
	}
	if cfg.ArchiveDir == "" {
		cfg.ArchiveDir = filepath.Join(s.baseDir, "logs")
	}
	if cfg.RetentionDays <= 0 {
		cfg.RetentionDays = 30
	}
	if cfg.MaxLogs <= 0 {
		cfg.MaxLogs = 200000
	}
	if cfg.SSHTimeoutSec <= 0 {
		cfg.SSHTimeoutSec = 15
	}
	return cfg
}

func (s *SQLStore) SaveSyslogConfig(cfg SyslogConfig) {
	b, _ := json.Marshal(cfg)
	s.SetSetting("syslog_config", string(b))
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

func (s *SQLStore) GetAIConfig() AIConfig {
	cfg := defaultAIConfig()
	if raw := s.getSetting("ai_config"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
	}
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
	stored := in
	if stored.APIKey != "" {
		stored.APIKey = s.crypto.Encrypt(stored.APIKey)
	}
	b, _ := json.Marshal(stored)
	s.SetSetting("ai_config", string(b))
}

// ---------------------- 主机 CRUD ----------------------

func (s *SQLStore) SaveHost(h Host) (Host, error) {
	if h.Port <= 0 || h.Port > 65535 {
		h.Port = 22
	}
	if h.User == "" {
		h.User = "sysadmin"
	}
	if h.Group == "" {
		h.Group = "默认分组"
	}
	if h.AuthType == "" {
		h.AuthType = "key_file"
	}
	if h.ID == "" {
		h.ID = newID("lh_")
	} else if old, err := s.GetHost(h.ID); err == nil {
		if h.Secret == "" {
			h.Secret = old.Secret
		}
		if h.Passphrase == "" {
			h.Passphrase = old.Passphrase
		}
		if h.LastCollect == "" {
			h.LastCollect = old.LastCollect
		}
	}
	_, err := s.db.Exec(`INSERT INTO hosts (id, grp, name, ip, port, user_name, auth_type, secret, passphrase, jump_id, note, last_collect)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			grp=excluded.grp, name=excluded.name, ip=excluded.ip, port=excluded.port,
			user_name=excluded.user_name, auth_type=excluded.auth_type, secret=excluded.secret,
			passphrase=excluded.passphrase, jump_id=excluded.jump_id, note=excluded.note, last_collect=excluded.last_collect`,
		h.ID, h.Group, h.Name, h.IP, h.Port, h.User, h.AuthType,
		s.crypto.Encrypt(h.Secret), s.crypto.Encrypt(h.Passphrase), h.JumpID, h.Note, h.LastCollect)
	return h, err
}

func (s *SQLStore) GetHost(id string) (Host, error) {
	var h Host
	var encSec, encPass string
	err := s.db.QueryRow(`SELECT id, grp, name, ip, port, user_name, auth_type, secret, passphrase, jump_id, note, last_collect FROM hosts WHERE id = ?`, id).
		Scan(&h.ID, &h.Group, &h.Name, &h.IP, &h.Port, &h.User, &h.AuthType, &encSec, &encPass, &h.JumpID, &h.Note, &h.LastCollect)
	if err != nil {
		return h, err
	}
	h.Secret = s.crypto.Decrypt(encSec)
	h.Passphrase = s.crypto.Decrypt(encPass)
	return h, nil
}

func (s *SQLStore) ListHosts() ([]Host, error) {
	rows, err := s.db.Query(`SELECT id, grp, name, ip, port, user_name, auth_type, secret, passphrase, jump_id, note, last_collect FROM hosts ORDER BY grp, name, ip`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Host{}
	for rows.Next() {
		var h Host
		var encSec, encPass string
		if err := rows.Scan(&h.ID, &h.Group, &h.Name, &h.IP, &h.Port, &h.User, &h.AuthType, &encSec, &encPass, &h.JumpID, &h.Note, &h.LastCollect); err != nil {
			continue
		}
		h.Secret = s.crypto.Decrypt(encSec)
		h.Passphrase = s.crypto.Decrypt(encPass)
		out = append(out, h)
	}
	return out, nil
}

func (s *SQLStore) DeleteHost(id string) error {
	_, err := s.db.Exec(`DELETE FROM hosts WHERE id = ?`, id)
	return err
}

func (s *SQLStore) TouchHostCollect(id, ts string) {
	_, _ = s.db.Exec(`UPDATE hosts SET last_collect = ? WHERE id = ?`, ts, id)
}

// ---------------------- 日志写入、检索、统计、清理 ----------------------

func (s *SQLStore) InsertLog(entry LogEntry) (int64, error) {
	if entry.ReceivedAt == "" {
		entry.ReceivedAt = time.Now().Format("2006-01-02 15:04:05")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`INSERT INTO logs (received_at, log_time, source_ip, hostname, protocol, facility, fac_name, severity, sev_name, app_name, pid, message, raw)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		entry.ReceivedAt, entry.LogTime, entry.SourceIP, entry.Hostname, entry.Protocol,
		entry.Facility, entry.FacName, entry.Severity, entry.SevName, entry.AppName, entry.PID, entry.Message, entry.Raw)
	if err != nil {
		return 0, err
	}
	return res.LastInsertId()
}

func (s *SQLStore) InsertLogsBatch(entries []LogEntry) (int, error) {
	if len(entries) == 0 {
		return 0, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	stmt, err := tx.Prepare(`INSERT INTO logs (received_at, log_time, source_ip, hostname, protocol, facility, fac_name, severity, sev_name, app_name, pid, message, raw)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
	if err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	defer stmt.Close()
	inserted := 0
	for _, entry := range entries {
		if entry.ReceivedAt == "" {
			entry.ReceivedAt = time.Now().Format("2006-01-02 15:04:05")
		}
		if _, err := stmt.Exec(entry.ReceivedAt, entry.LogTime, entry.SourceIP, entry.Hostname, entry.Protocol,
			entry.Facility, entry.FacName, entry.Severity, entry.SevName, entry.AppName, entry.PID, entry.Message, entry.Raw); err == nil {
			inserted++
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return inserted, nil
}

func buildLogWhere(f LogFilter) (string, []any) {
	var conds []string
	var args []any
	if q := strings.TrimSpace(f.Query); q != "" {
		like := "%" + q + "%"
		conds = append(conds, `(message LIKE ? OR raw LIKE ? OR app_name LIKE ? OR hostname LIKE ? OR source_ip LIKE ?)`)
		args = append(args, like, like, like, like, like)
	}
	if v := strings.TrimSpace(f.SourceIP); v != "" {
		conds = append(conds, `source_ip = ?`)
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Hostname); v != "" {
		conds = append(conds, `hostname = ?`)
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.AppName); v != "" {
		conds = append(conds, `app_name = ?`)
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.Protocol); v != "" {
		conds = append(conds, `protocol = ?`)
		args = append(args, v)
	}
	if f.Severity >= 0 && f.Severity <= 7 {
		conds = append(conds, `severity = ?`)
		args = append(args, f.Severity)
	} else if f.MaxSev >= 0 && f.MaxSev <= 7 {
		conds = append(conds, `severity <= ?`)
		args = append(args, f.MaxSev)
	}
	if v := strings.TrimSpace(f.FromTime); v != "" {
		conds = append(conds, `received_at >= ?`)
		args = append(args, v)
	}
	if v := strings.TrimSpace(f.ToTime); v != "" {
		conds = append(conds, `received_at <= ?`)
		args = append(args, v)
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

func (s *SQLStore) QueryLogs(f LogFilter) ([]LogEntry, int64, error) {
	if f.Page <= 0 {
		f.Page = 1
	}
	if f.PageSize <= 0 || f.PageSize > 500 {
		f.PageSize = 50
	}
	where, args := buildLogWhere(f)
	var total int64
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM logs`+where, args...).Scan(&total)

	offset := (f.Page - 1) * f.PageSize
	qArgs := append(append([]any{}, args...), f.PageSize, offset)
	rows, err := s.db.Query(`SELECT id, received_at, log_time, source_ip, hostname, protocol, facility, fac_name, severity, sev_name, app_name, pid, message, raw
		FROM logs`+where+` ORDER BY id DESC LIMIT ? OFFSET ?`, qArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []LogEntry{}
	for rows.Next() {
		var e LogEntry
		if err := rows.Scan(&e.ID, &e.ReceivedAt, &e.LogTime, &e.SourceIP, &e.Hostname, &e.Protocol,
			&e.Facility, &e.FacName, &e.Severity, &e.SevName, &e.AppName, &e.PID, &e.Message, &e.Raw); err == nil {
			out = append(out, e)
		}
	}
	return out, total, nil
}

func (s *SQLStore) GetLogsByIDs(ids []int64) ([]LogEntry, error) {
	if len(ids) == 0 {
		return []LogEntry{}, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	rows, err := s.db.Query(`SELECT id, received_at, log_time, source_ip, hostname, protocol, facility, fac_name, severity, sev_name, app_name, pid, message, raw
		FROM logs WHERE id IN (`+strings.Join(placeholders, ",")+`) ORDER BY id ASC`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LogEntry{}
	for rows.Next() {
		var e LogEntry
		if err := rows.Scan(&e.ID, &e.ReceivedAt, &e.LogTime, &e.SourceIP, &e.Hostname, &e.Protocol,
			&e.Facility, &e.FacName, &e.Severity, &e.SevName, &e.AppName, &e.PID, &e.Message, &e.Raw); err == nil {
			out = append(out, e)
		}
	}
	return out, nil
}

func (s *SQLStore) DeleteLogsByIDs(ids []int64) (int64, error) {
	if len(ids) == 0 {
		return 0, nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	res, err := s.db.Exec(`DELETE FROM logs WHERE id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *SQLStore) PurgeLogs(olderThanDays, maxKeep int) (int64, error) {
	var deleted int64
	if olderThanDays > 0 {
		cutoff := time.Now().AddDate(0, 0, -olderThanDays).Format("2006-01-02 15:04:05")
		if res, err := s.db.Exec(`DELETE FROM logs WHERE received_at < ?`, cutoff); err == nil {
			n, _ := res.RowsAffected()
			deleted += n
		}
	}
	if maxKeep > 0 {
		if res, err := s.db.Exec(`DELETE FROM logs WHERE id NOT IN (SELECT id FROM logs ORDER BY id DESC LIMIT ?)`, maxKeep); err == nil {
			n, _ := res.RowsAffected()
			deleted += n
		}
	}
	return deleted, nil
}

func (s *SQLStore) GetLogStats() LogStats {
	st := LogStats{
		BySeverity: map[string]int64{},
		TopHosts:   []HostLogCount{},
	}
	todayPrefix := time.Now().Format("2006-01-02") + "%"
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM logs`).Scan(&st.Total)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM logs WHERE received_at LIKE ?`, todayPrefix).Scan(&st.TodayCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM logs WHERE severity <= 3`).Scan(&st.ErrorCount)
	_ = s.db.QueryRow(`SELECT COUNT(*) FROM logs WHERE severity = 4`).Scan(&st.WarnCount)
	_ = s.db.QueryRow(`SELECT COUNT(DISTINCT COALESCE(NULLIF(hostname,''), source_ip)) FROM logs`).Scan(&st.SourceHosts)

	if rows, err := s.db.Query(`SELECT sev_name, COUNT(*) FROM logs GROUP BY sev_name`); err == nil {
		for rows.Next() {
			var k string
			var cnt int64
			if err := rows.Scan(&k, &cnt); err == nil {
				st.BySeverity[k] = cnt
			}
		}
		_ = rows.Close()
	}
	if rows, err := s.db.Query(`SELECT COALESCE(NULLIF(hostname,''), source_ip) AS h, COUNT(*) AS c FROM logs GROUP BY h ORDER BY c DESC LIMIT 8`); err == nil {
		for rows.Next() {
			var hc HostLogCount
			if err := rows.Scan(&hc.Host, &hc.Count); err == nil {
				st.TopHosts = append(st.TopHosts, hc)
			}
		}
		_ = rows.Close()
	}
	return st
}

func (s *SQLStore) DistinctFacets() (hosts []string, apps []string, ips []string) {
	hosts, apps, ips = []string{}, []string{}, []string{}
	if rows, err := s.db.Query(`SELECT DISTINCT hostname FROM logs WHERE hostname != '' ORDER BY hostname LIMIT 100`); err == nil {
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				hosts = append(hosts, v)
			}
		}
		_ = rows.Close()
	}
	if rows, err := s.db.Query(`SELECT DISTINCT app_name FROM logs WHERE app_name != '' ORDER BY app_name LIMIT 100`); err == nil {
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				apps = append(apps, v)
			}
		}
		_ = rows.Close()
	}
	if rows, err := s.db.Query(`SELECT DISTINCT source_ip FROM logs WHERE source_ip != '' ORDER BY source_ip LIMIT 100`); err == nil {
		for rows.Next() {
			var v string
			if rows.Scan(&v) == nil {
				ips = append(ips, v)
			}
		}
		_ = rows.Close()
	}
	return
}

// ---------------------- 远端采集检查记录 & AI 分析历史 ----------------------

func (s *SQLStore) SaveRemoteCheck(rec RemoteCheckRecord) error {
	if rec.ID == "" {
		rec.ID = newID("rc_")
	}
	if rec.CheckedAt == "" {
		rec.CheckedAt = time.Now().Format("2006-01-02 15:04:05")
	}
	reach, fwd := 0, 0
	if rec.Reachable {
		reach = 1
	}
	if rec.ForwardOK {
		fwd = 1
	}
	_, err := s.db.Exec(`INSERT INTO remote_checks (id, checked_at, host_id, host_name, host_ip, reachable, error, rsyslog_state, journald_state, remote_rules, forward_ok, var_log_size, recent_preview)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.CheckedAt, rec.HostID, rec.HostName, rec.HostIP, reach, rec.Error,
		rec.RsyslogState, rec.JournaldState, rec.RemoteRules, fwd, rec.VarLogSize, rec.RecentPreview)
	if err == nil {
		_, _ = s.db.Exec(`DELETE FROM remote_checks WHERE id NOT IN (SELECT id FROM remote_checks ORDER BY checked_at DESC LIMIT 200)`)
	}
	return err
}

func (s *SQLStore) ListRemoteChecks(limit int) ([]RemoteCheckRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.Query(`SELECT id, checked_at, host_id, host_name, host_ip, reachable, error, rsyslog_state, journald_state, remote_rules, forward_ok, var_log_size, recent_preview
		FROM remote_checks ORDER BY checked_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RemoteCheckRecord{}
	for rows.Next() {
		var r RemoteCheckRecord
		var reach, fwd int
		if err := rows.Scan(&r.ID, &r.CheckedAt, &r.HostID, &r.HostName, &r.HostIP, &reach, &r.Error,
			&r.RsyslogState, &r.JournaldState, &r.RemoteRules, &fwd, &r.VarLogSize, &r.RecentPreview); err == nil {
			r.Reachable = reach == 1
			r.ForwardOK = fwd == 1
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *SQLStore) SaveAIAnalysis(rec AIAnalysisRecord) error {
	if rec.ID == "" {
		rec.ID = newID("la_")
	}
	if rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
	}
	idsJSON, _ := json.Marshal(rec.LogIDs)
	findingsJSON, _ := json.Marshal(rec.Findings)
	_, err := s.db.Exec(`INSERT INTO ai_analyses (id, created_at, log_count, log_ids_json, question, mode, model, risk_level, summary, findings_json, markdown, duration_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		rec.ID, rec.CreatedAt, rec.LogCount, string(idsJSON), rec.Question, rec.Mode, rec.Model,
		rec.RiskLevel, rec.Summary, string(findingsJSON), rec.Markdown, rec.DurationMs)
	if err == nil {
		_, _ = s.db.Exec(`DELETE FROM ai_analyses WHERE id NOT IN (SELECT id FROM ai_analyses ORDER BY created_at DESC LIMIT 50)`)
	}
	return err
}

func (s *SQLStore) ListAIAnalyses(limit int) ([]AIAnalysisRecord, error) {
	if limit <= 0 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT id, created_at, log_count, log_ids_json, question, mode, model, risk_level, summary, findings_json, markdown, duration_ms
		FROM ai_analyses ORDER BY created_at DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AIAnalysisRecord{}
	for rows.Next() {
		var r AIAnalysisRecord
		var idsStr, fStr string
		if err := rows.Scan(&r.ID, &r.CreatedAt, &r.LogCount, &idsStr, &r.Question, &r.Mode, &r.Model,
			&r.RiskLevel, &r.Summary, &fStr, &r.Markdown, &r.DurationMs); err == nil {
			_ = json.Unmarshal([]byte(idsStr), &r.LogIDs)
			_ = json.Unmarshal([]byte(fStr), &r.Findings)
			if r.LogIDs == nil {
				r.LogIDs = []int64{}
			}
			if r.Findings == nil {
				r.Findings = []LogFinding{}
			}
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *SQLStore) DeleteAIAnalysis(id string) error {
	_, err := s.db.Exec(`DELETE FROM ai_analyses WHERE id = ?`, id)
	return err
}
