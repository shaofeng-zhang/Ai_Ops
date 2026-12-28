package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wailsrt "github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/crypto/ssh"
	_ "modernc.org/sqlite"
)

//go:embed all:frontend/dist
var webAssets embed.FS

var highRiskPorts = map[int]string{
	1433:  "SQL Server",
	2375:  "Docker 未加密 API",
	3306:  "MySQL",
	5432:  "PostgreSQL",
	6379:  "Redis",
	9200:  "Elasticsearch",
	11211: "Memcached",
	27017: "MongoDB",
}

// collectScript 统一远端采集脚本。
// 日常巡检 + 等保三级合规所需数据一次性采集，评估层按任务类型/所选项目过滤。
// 等保三级要求：SYS_ACCTS 忽略系统内置用户 sysadmin。
const collectScript = `
export LC_ALL=C

# 默认非 root 用户（如 sysadmin）具备无密码 sudo，自动静默提权采集特权项
SUDO=""
if [ "$(id -u)" -ne 0 ] && sudo -n true 2>/dev/null; then
    SUDO="sudo -n"
fi

echo "===SYS==="
echo "HOSTNAME=$(hostname 2>/dev/null)"
echo "OS=$( (. /etc/os-release 2>/dev/null && printf '%s' "$PRETTY_NAME") || uname -o )"
echo "KERNEL=$(uname -r 2>/dev/null)"
echo "ARCH=$(uname -m 2>/dev/null)"
echo "UPTIME=$(uptime -p 2>/dev/null || uptime 2>/dev/null)"
echo "BOOT_TIME=$(who -b 2>/dev/null | awk '{print $3,$4}')"
echo "CPU_CORES=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null)"
echo "CPU_MODEL=$(awk -F': ' '/model name/{print $2; exit}' /proc/cpuinfo 2>/dev/null)"
echo "LOAD=$(awk '{print $1,$2,$3}' /proc/loadavg 2>/dev/null)"
echo "PROCS=$(ps -e --no-headers 2>/dev/null | wc -l)"

echo "===CPU_USAGE==="
if [ -r /proc/stat ]; then
    read _ u1 n1 s1 i1 w1 q1 sq1 _ < /proc/stat
    sleep 1
    read _ u2 n2 s2 i2 w2 q2 sq2 _ < /proc/stat
    t1=$((u1+n1+s1+i1+w1+q1+sq1))
    t2=$((u2+n2+s2+i2+w2+q2+sq2))
    idle=$(( (i2+w2) - (i1+w1) ))
    iow=$(( w2 - w1 ))
    tot=$((t2 - t1))
    if [ "$tot" -gt 0 ]; then
        awk -v i="$idle" -v w="$iow" -v t="$tot" 'BEGIN{printf "%.1f %.1f\n", (t-i)*100/t, w*100/t}'
    else
        echo "0.0 0.0"
    fi
fi

echo "===MEM==="
free -m 2>/dev/null | awk '/^Mem:/{print "MEM="$2,$3,$7} /^Swap:/{print "SWAP="$2,$3}'

echo "===DISK==="
if df -P -T -h / >/dev/null 2>&1; then
    df -P -T -h 2>/dev/null | awk 'NR>1 {
        m=$7; for(i=8;i<=NF;i++) m=m" "$i;
        if ($1 ~ /^(\/dev\/loop|\/dev\/sr|\/dev\/cdrom)/ || tolower($1) ~ /\.iso$/) next;
        if ($2 ~ /^(tmpfs|devtmpfs|overlay|squashfs|iso9660|udf|efivarfs|ramfs|devpts|proc|sysfs|cgroup|cgroup2|autofs|nsfs|tracefs|fuse\.snapfuse)$/) next;
        if (m ~ /^(\/snap(\/|$)|\/var\/lib\/snapd(\/|$)|\/run\/snapd(\/|$)|\/cdrom(\/|$)|\/media\/cdrom)/) next;
        print $1"|"$3"|"$4"|"$5"|"$6"|"m
    }'
else
    df -P -h 2>/dev/null | awk 'NR>1 {
        m=$6; for(i=7;i<=NF;i++) m=m" "$i;
        if ($1 ~ /^(tmpfs|devtmpfs|overlay|squashfs|none|udev|efivarfs|\/dev\/loop|\/dev\/sr|\/dev\/cdrom)/ || tolower($1) ~ /\.iso$/) next;
        if (m ~ /^(\/snap(\/|$)|\/var\/lib\/snapd(\/|$)|\/run\/snapd(\/|$)|\/cdrom(\/|$)|\/media\/cdrom)/) next;
        print $1"|"$2"|"$3"|"$4"|"$5"|"m
    }'
fi

echo "===INODE==="
if df -P -T -i / >/dev/null 2>&1; then
    df -P -T -i 2>/dev/null | awk 'NR>1 {
        m=$7; for(i=8;i<=NF;i++) m=m" "$i;
        if ($1 ~ /^(\/dev\/loop|\/dev\/sr|\/dev\/cdrom)/ || tolower($1) ~ /\.iso$/) next;
        if ($2 ~ /^(tmpfs|devtmpfs|overlay|squashfs|iso9660|udf|efivarfs|ramfs|devpts|proc|sysfs|cgroup|cgroup2|autofs|nsfs|tracefs|fuse\.snapfuse)$/) next;
        if (m ~ /^(\/snap(\/|$)|\/var\/lib\/snapd(\/|$)|\/run\/snapd(\/|$)|\/cdrom(\/|$)|\/media\/cdrom)/) next;
        print $1"|"$6"|"m
    }'
else
    df -P -i 2>/dev/null | awk 'NR>1 {
        m=$6; for(i=7;i<=NF;i++) m=m" "$i;
        if ($1 ~ /^(tmpfs|devtmpfs|overlay|squashfs|none|udev|efivarfs|\/dev\/loop|\/dev\/sr|\/dev\/cdrom)/ || tolower($1) ~ /\.iso$/) next;
        if (m ~ /^(\/snap(\/|$)|\/var\/lib\/snapd(\/|$)|\/run\/snapd(\/|$)|\/cdrom(\/|$)|\/media\/cdrom)/) next;
        print $1"|"$5"|"m
    }'
fi

echo "===RO_MOUNTS==="
awk '($4 ~ /^ro,/ || $4=="ro") {
    if ($1 ~ /^(\/dev\/loop|\/dev\/sr|\/dev\/cdrom)/ || tolower($1) ~ /\.iso$/) next;
    if ($3 ~ /^(tmpfs|devtmpfs|overlay|squashfs|iso9660|udf|efivarfs|ramfs|devpts|proc|sysfs|cgroup|cgroup2|autofs|nsfs|tracefs|securityfs|debugfs|pstore|configfs|fusectl|mqueue|hugetlbfs|bpf|fuse\..*)$/) next;
    if ($2 ~ /^(\/snap(\/|$)|\/var\/lib\/snapd(\/|$)|\/run\/snapd(\/|$)|\/cdrom(\/|$)|\/media\/cdrom|\/sys(\/|$)|\/proc(\/|$)|\/dev(\/|$))/) next;
    print $2
}' /proc/mounts 2>/dev/null | head -n 10

echo "===TOP_PROCS==="
ps -eo pid,pcpu,pmem,comm --sort=-pcpu 2>/dev/null | head -n 6

echo "===ZOMBIE==="
ps -eo stat,pid,comm 2>/dev/null | awk '$1 ~ /^Z/{print $2":"$3}' | head -n 10

echo "===FAILED_SVC==="
systemctl --failed --no-legend --no-pager 2>/dev/null | awk '{print $1}' | head -n 20

echo "===NET_DEV==="
awk 'NR>2 {gsub(":","",$1); if($3>0 || $11>0) print $1" rx_err="$3" tx_err="$11}' /proc/net/dev 2>/dev/null | head -n 10

echo "===CONN_STAT==="
($SUDO ss -ant 2>/dev/null || $SUDO netstat -ant 2>/dev/null) | awk 'NR>1{print $1}' | sort | uniq -c | head -n 10

echo "===LISTEN==="
($SUDO ss -tuln 2>/dev/null || $SUDO netstat -tuln 2>/dev/null) | awk 'NR>1{print $1,$5}' | head -n 60

echo "===LOG_SIZE==="
$SUDO du -sh /var/log 2>/dev/null | awk '{print $1}'

echo "===OOM_EVENTS==="
($SUDO dmesg 2>/dev/null || true) | grep -iE 'Out of memory|oom-killer|Killed process' | tail -n 5

echo "===SYS_ERR_LOG==="
$SUDO journalctl -p err -n 8 --no-pager 2>/dev/null | tail -n 8

echo "===LOGGED_USERS==="
who 2>/dev/null | awk '{print $1"@"$2}'

echo "===FAILED_LOGINS==="
($SUDO lastb -n 20 2>/dev/null | grep -v '^$' | wc -l)

echo "===CRON_JOBS==="
( ($SUDO crontab -l 2>/dev/null || true); ls /etc/cron.d 2>/dev/null ) | grep -Ev '^[[:space:]]*(#|$)' | wc -l

echo "===CONFIG_BASIC==="
echo "ntp_sync=$(timedatectl show -p NTPSynchronized --value 2>/dev/null)"
echo "ulimit_n=$(ulimit -n 2>/dev/null)"
echo "file_nr=$(cat /proc/sys/fs/file-nr 2>/dev/null | awk '{print $1"/"$3}')"

echo "===UID0==="
awk -F: '($3==0 && $1!="root"){print $1}' /etc/passwd 2>/dev/null

echo "===SYS_ACCTS==="
# 等保三级：忽略系统内置用户 sysadmin
awk -F: '($3<1000 && $1!="root" && $1!="sysadmin" && $7!~/(nologin|false|sync|shutdown|halt)$/){print $1":"$7}' /etc/passwd 2>/dev/null

echo "===EMPTY_PWD_ACCTS==="
$SUDO awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null | head -n 10

echo "===PERM==="
$SUDO stat -c '%a:%n' /etc/passwd /etc/shadow /etc/group /etc/gshadow /etc/passwd- /etc/shadow- /etc/ssh/sshd_config 2>/dev/null

echo "===UMASK==="
grep -E '^[[:space:]]*UMASK' /etc/login.defs 2>/dev/null

echo "===SUDOERS_RISK==="
# 忽略注释行，以及默认的 root / sysadmin 免密 sudo 配置
$SUDO grep -REn 'NOPASSWD|ALL=\(ALL\)' /etc/sudoers /etc/sudoers.d 2>/dev/null \
    | grep -Ev '^[^:]+:[0-9]+:[[:space:]]*#' \
    | grep -Ev '^[^:]+:[0-9]+:[[:space:]]*(root|sysadmin|%sysadmin)[[:space:]]' \
    | head -n 10

echo "===SSHD==="
($SUDO sshd -T 2>/dev/null || $SUDO grep -Ev '^[[:space:]]*(#|$)' /etc/ssh/sshd_config 2>/dev/null) \
    | tr 'A-Z' 'a-z' \
    | grep -E '^(permitrootlogin|passwordauthentication|permitemptypasswords|maxauthtries|clientaliveinterval|clientalivecountmax|allowusers|denyusers|protocol|port)[[:space:]=]'

echo "===PASS_POLICY==="
grep -Ev '^[[:space:]]*(#|$)' /etc/login.defs 2>/dev/null | grep -E '^(PASS_MAX_DAYS|PASS_MIN_LEN|PASS_WARN_AGE)[[:space:]]'

echo "===FAIL_LOCK==="
$SUDO grep -E 'pam_faillock|pam_tally2' /etc/pam.d/common-auth /etc/pam.d/system-auth 2>/dev/null | head -n 5

echo "===SEC_SVC==="
echo "firewalld=$(systemctl is-active firewalld 2>/dev/null)"
echo "ufw=$(systemctl is-active ufw 2>/dev/null)"
echo "iptables_rules=$($SUDO iptables -S 2>/dev/null | wc -l)"
echo "selinux=$(getenforce 2>/dev/null)"
echo "apparmor=$($SUDO aa-status --enabled 2>/dev/null && echo enabled || echo disabled)"
echo "auditd=$(systemctl is-active auditd 2>/dev/null)"
echo "audit_rules=$($SUDO auditctl -l 2>/dev/null | wc -l)"
echo "journald=$(systemctl is-active systemd-journald 2>/dev/null)"
echo "chronyd=$(systemctl is-active chronyd 2>/dev/null)"
echo "ntpd=$(systemctl is-active ntpd 2>/dev/null)"

echo "===DANGER_SVC==="
systemctl list-unit-files --no-legend --no-pager 2>/dev/null \
    | grep -E '^(telnet|rsh|rexec|tftp|vsftpd|talk|ypbind)' \
    | grep -E 'enabled' | awk '{print $1}'

echo "===END==="
`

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
	LastCheck   string `json:"last_check"`
	Fingerprint string `json:"fingerprint"`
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
	LastCheck     string `json:"last_check"`
	Fingerprint   string `json:"fingerprint"`
}

type Thresholds struct {
	CPUWarn  float64 `json:"cpu_warn"`
	CPUCrit  float64 `json:"cpu_crit"`
	MemWarn  float64 `json:"mem_warn"`
	MemCrit  float64 `json:"mem_crit"`
	DiskWarn float64 `json:"disk_warn"`
	DiskCrit float64 `json:"disk_crit"`
	LoadWarn float64 `json:"load_warn"`
	LoadCrit float64 `json:"load_crit"`
}

func defaultThresholds() Thresholds {
	return Thresholds{CPUWarn: 75, CPUCrit: 90, MemWarn: 80, MemCrit: 92, DiskWarn: 80, DiskCrit: 90, LoadWarn: 1.0, LoadCrit: 2.0}
}

type ReportProfile struct {
	Title     string `json:"title"`
	Org       string `json:"org"`
	Inspector string `json:"inspector"`
}

type SysConfig struct {
	Workers     int   `json:"workers"`
	TimeoutSec  int   `json:"timeout_sec"`
	KeepHistory int   `json:"keep_history"`
	CloseToTray *bool `json:"close_to_tray,omitempty"`
}

func (sc SysConfig) CloseToTrayEnabled() bool {
	if sc.CloseToTray == nil {
		return true
	}
	return *sc.CloseToTray
}

func defaultSysConfig(w, t int) SysConfig {
	defTray := true
	return SysConfig{Workers: w, TimeoutSec: t, KeepHistory: 50, CloseToTray: &defTray}
}

type SysInfo struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Kernel   string `json:"kernel"`
	Arch     string `json:"arch"`
	Uptime   string `json:"uptime"`
	BootTime string `json:"boot_time"`
	CPUModel string `json:"cpu_model"`
	CPUCores int    `json:"cpu_cores"`
	Procs    int    `json:"procs"`
	CronJobs int    `json:"cron_jobs"`
}

type Metrics struct {
	CPUPct      float64 `json:"cpu_pct"`
	IOWaitPct   float64 `json:"iowait_pct"`
	MemPct      float64 `json:"mem_pct"`
	MemTotalMB  int     `json:"mem_total_mb"`
	SwapPct     float64 `json:"swap_pct"`
	DiskMaxPct  int     `json:"disk_max_pct"`
	InodeMaxPct int     `json:"inode_max_pct"`
	Load        string  `json:"load"`
	Load1m      float64 `json:"load_1m"`
	ZombieCnt   int     `json:"zombie_cnt"`
}

type DiskInfo struct {
	FS    string `json:"fs"`
	Size  string `json:"size"`
	Used  string `json:"used"`
	Avail string `json:"avail"`
	Pct   int    `json:"pct"`
	Mount string `json:"mount"`
}

type CheckItem struct {
	ID     string `json:"id"`
	Cat    string `json:"cat"`
	Title  string `json:"title"`
	Level  string `json:"level"` // OK | WARN | CRIT
	Detail string `json:"detail"`
	Advice string `json:"advice"`
	Domain string `json:"domain,omitempty"` // 等保控制域：身份鉴别/访问控制/安全审计/入侵防范/集中管控
}

type HostResult struct {
	Key         string         `json:"key"`
	HostID      string         `json:"host_id"`
	Group       string         `json:"group"`
	Name        string         `json:"name"`
	IP          string         `json:"ip"`
	Port        int            `json:"port"`
	Status      string         `json:"status"`
	Reachable   bool           `json:"reachable"`
	Error       string         `json:"error"`
	LatencyMS   int64          `json:"latency_ms"`
	Fingerprint string         `json:"fingerprint"`
	Score       int            `json:"score"`
	CritCnt     int            `json:"crit_cnt"`
	WarnCnt     int            `json:"warn_cnt"`
	OkCnt       int            `json:"ok_cnt"`
	Sys         SysInfo        `json:"sys"`
	Metrics     Metrics        `json:"metrics"`
	Disks       []DiskInfo     `json:"disks"`
	Checks      []CheckItem    `json:"checks"`
	Details     map[string]any `json:"details,omitempty"`
}

type RunRecord struct {
	ID         string       `json:"id"`
	Time       string       `json:"time"`
	Trigger    string       `json:"trigger"`
	TaskType   string       `json:"task_type"` // daily | compliance
	Categories []string     `json:"categories"`
	Total      int          `json:"total"`
	Online     int          `json:"online"`
	Offline    int          `json:"offline"`
	CritTotal  int          `json:"crit_total"`
	WarnTotal  int          `json:"warn_total"`
	OkTotal    int          `json:"ok_total"`
	AvgScore   float64      `json:"avg_score"`
	DurationMS int64        `json:"duration_ms"`
	Results    []HostResult `json:"results"`
}

type ScheduleTask struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Enabled     bool     `json:"enabled"`
	TaskType    string   `json:"task_type"` // daily | compliance
	CheckMode   string   `json:"check_mode"` // snapshot | daily
	Mode        string   `json:"mode"`       // interval | daily
	IntervalMin int      `json:"interval_min"`
	DailyAt     string   `json:"daily_at"` // HH:MM
	HostIDs     []string `json:"host_ids"`
	Categories  []string `json:"categories"`
	LastRun     string   `json:"last_run"`
	NextRun     string   `json:"next_run"`
	LastStatus  string   `json:"last_status"`
}

type FixTicket struct {
	ID        string `json:"id"`
	HostKey   string `json:"host_key"`
	HostName  string `json:"host_name"`
	CheckID   string `json:"check_id"`
	Title     string `json:"title"`
	Level     string `json:"level"`
	Status    string `json:"status"` // open | fixed | verified
	Reviewer  string `json:"reviewer"`
	Note      string `json:"note"`
	UpdatedAt string `json:"updated_at"`
}

type DiffResult struct {
	Enabled      bool     `json:"enabled"`
	BaselineID   string   `json:"baseline_id"`
	BaselineTime string   `json:"baseline_time"`
	Worse        []string `json:"worse"`
	Better       []string `json:"better"`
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
		LastCheck:     h.LastCheck,
		Fingerprint:   h.Fingerprint,
	}
	if h.AuthType == "key_file" {
		sh.KeyPath = h.Secret
	}
	return sh
}

func newID(prefix string) string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

// ---------------------- 凭据加密（AES-256-GCM） ----------------------

type Crypto struct {
	key    []byte
	keySrc string
}

func newCrypto(dbPath string) (*Crypto, error) {
	for _, envName := range []string{"SUPOOL_KEY", "SHAOFENG_KEY"} {
		if env := strings.TrimSpace(os.Getenv(envName)); env != "" {
			key, err := hex.DecodeString(env)
			if err != nil || len(key) != 32 {
				return nil, fmt.Errorf("环境变量 %s 必须是 64 位 hex 字符串（32 字节）", envName)
			}
			return &Crypto{key: key, keySrc: "环境变量 " + envName}, nil
		}
	}
	dir := filepath.Dir(dbPath)
	keyPath := filepath.Join(dir, "supool.key")
	legacyKeyPath := filepath.Join(dir, "shaofeng.key")
	for _, p := range []string{keyPath, legacyKeyPath} {
		if data, err := os.ReadFile(p); err == nil {
			key, err := hex.DecodeString(strings.TrimSpace(string(data)))
			if err == nil && len(key) == 32 {
				return &Crypto{key: key, keySrc: p}, nil
			}
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.WriteFile(keyPath, []byte(hex.EncodeToString(key)), 0600); err != nil {
		return nil, fmt.Errorf("写入密钥文件失败: %w", err)
	}
	return &Crypto{key: key, keySrc: keyPath + "（自动生成）"}, nil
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
	_, _ = rand.Read(nonce)
	ct := gcm.Seal(nonce, nonce, []byte(plain), nil)
	return "enc:" + base64.StdEncoding.EncodeToString(ct)
}

func (c *Crypto) Decrypt(enc string) string {
	if !strings.HasPrefix(enc, "enc:") {
		return enc
	}
	data, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(enc, "enc:"))
	if err != nil {
		return enc
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return enc
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return enc
	}
	ns := gcm.NonceSize()
	if len(data) < ns {
		return enc
	}
	nonce, ct := data[:ns], data[ns:]
	plain, err := gcm.Open(nil, nonce, ct, nil)
	if err != nil {
		return enc
	}
	return string(plain)
}

// ---------------------- SQLite 存储 ----------------------

type SQLStore struct {
	db     *sql.DB
	dbPath string
	crypto *Crypto
}

func NewSQLStore(path string) (*SQLStore, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		_ = os.MkdirAll(dir, 0755)
	}
	cry, err := newCrypto(path)
	if err != nil {
		return nil, err
	}
	dsn := fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)", path)
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	store := &SQLStore{db: db, dbPath: path, crypto: cry}
	if err := store.initSchema(); err != nil {
		return nil, err
	}
	return store, nil
}

func (s *SQLStore) initSchema() error {
	stmts := []string{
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
			last_check TEXT DEFAULT '',
			fingerprint TEXT DEFAULT ''
		)`,
		`CREATE TABLE IF NOT EXISTS runs (
			id TEXT PRIMARY KEY,
			time TEXT,
			trigger_name TEXT,
			task_type TEXT DEFAULT 'daily',
			categories TEXT DEFAULT '[]',
			total INTEGER,
			online INTEGER,
			offline INTEGER,
			crit_total INTEGER,
			warn_total INTEGER,
			ok_total INTEGER DEFAULT 0,
			avg_score REAL,
			duration_ms INTEGER DEFAULT 0,
			results TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS settings (
			key TEXT PRIMARY KEY,
			value TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS schedules (
			id TEXT PRIMARY KEY,
			name TEXT,
			enabled INTEGER,
			task_type TEXT DEFAULT 'daily',
			check_mode TEXT DEFAULT 'snapshot',
			mode TEXT,
			interval_min INTEGER,
			daily_at TEXT,
			host_ids TEXT,
			categories TEXT,
			last_run TEXT,
			next_run TEXT,
			last_status TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS tickets (
			id TEXT PRIMARY KEY,
			host_key TEXT,
			host_name TEXT,
			check_id TEXT,
			title TEXT,
			level TEXT,
			status TEXT,
			reviewer TEXT,
			note TEXT,
			updated_at TEXT
		)`,
		`CREATE TABLE IF NOT EXISTS ai_reviews (
			id TEXT PRIMARY KEY,
			created_at TEXT,
			run_id TEXT,
			scope TEXT,
			host_filter TEXT,
			domain_filter TEXT,
			mode TEXT,
			model TEXT,
			risk_level TEXT,
			summary TEXT,
			items_json TEXT,
			markdown TEXT,
			duration_ms INTEGER DEFAULT 0
		)`,
	}
	for _, st := range stmts {
		if _, err := s.db.Exec(st); err != nil {
			return err
		}
	}
	// 兼容旧库：自动补列（忽略已存在错误）
	migrations := []string{
		`ALTER TABLE runs ADD COLUMN task_type TEXT DEFAULT 'daily'`,
		`ALTER TABLE runs ADD COLUMN categories TEXT DEFAULT '[]'`,
		`ALTER TABLE runs ADD COLUMN ok_total INTEGER DEFAULT 0`,
		`ALTER TABLE runs ADD COLUMN duration_ms INTEGER DEFAULT 0`,
		`ALTER TABLE schedules ADD COLUMN task_type TEXT DEFAULT 'daily'`,
		`ALTER TABLE schedules ADD COLUMN check_mode TEXT DEFAULT 'snapshot'`,
	}
	for _, m := range migrations {
		_, _ = s.db.Exec(m)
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

func (s *SQLStore) GetThresholds() Thresholds {
	t := defaultThresholds()
	if raw := s.getSetting("thresholds"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &t)
	}
	return t
}

func (s *SQLStore) GetProfile() ReportProfile {
	var p ReportProfile
	if raw := s.getSetting("profile"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &p)
	}
	return p
}

func (s *SQLStore) GetSysConfig(defWorkers, defTimeout int) SysConfig {
	sc := defaultSysConfig(defWorkers, defTimeout)
	if raw := s.getSetting("sys_config"); raw != "" {
		_ = json.Unmarshal([]byte(raw), &sc)
	}
	if sc.Workers <= 0 {
		sc.Workers = defWorkers
	}
	if sc.TimeoutSec <= 0 {
		sc.TimeoutSec = defTimeout
	}
	if sc.KeepHistory <= 0 {
		sc.KeepHistory = 50
	}
	if sc.CloseToTray == nil {
		defTray := true
		sc.CloseToTray = &defTray
	}
	return sc
}

func (s *SQLStore) GetBaselineRunID() string { return s.getSetting("baseline_run_id") }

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
		h.ID = newID("h_")
		encSecret := s.crypto.Encrypt(h.Secret)
		encPass := s.crypto.Encrypt(h.Passphrase)
		_, err := s.db.Exec(`INSERT INTO hosts (id, grp, name, ip, port, user_name, auth_type, secret, passphrase, jump_id, note, last_check, fingerprint)
			VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`,
			h.ID, h.Group, h.Name, h.IP, h.Port, h.User, h.AuthType, encSecret, encPass, h.JumpID, h.Note, h.LastCheck, h.Fingerprint)
		return h, err
	}

	var oldSecret, oldPass, oldAuth string
	_ = s.db.QueryRow(`SELECT secret, passphrase, auth_type FROM hosts WHERE id = ?`, h.ID).Scan(&oldSecret, &oldPass, &oldAuth)

	encSecret := oldSecret
	if h.Secret != "" {
		encSecret = s.crypto.Encrypt(h.Secret)
	} else if oldAuth != h.AuthType {
		encSecret = ""
	}
	encPass := oldPass
	if h.Passphrase != "" {
		encPass = s.crypto.Encrypt(h.Passphrase)
	} else if oldAuth != h.AuthType {
		encPass = ""
	}

	_, err := s.db.Exec(`UPDATE hosts SET grp=?, name=?, ip=?, port=?, user_name=?, auth_type=?, secret=?, passphrase=?, jump_id=?, note=?, last_check=?, fingerprint=? WHERE id=?`,
		h.Group, h.Name, h.IP, h.Port, h.User, h.AuthType, encSecret, encPass, h.JumpID, h.Note, h.LastCheck, h.Fingerprint, h.ID)
	return h, err
}

func (s *SQLStore) ListHosts() ([]Host, error) {
	rows, err := s.db.Query(`SELECT id, grp, name, ip, port, user_name, auth_type, secret, passphrase, jump_id, note, last_check, fingerprint
		FROM hosts ORDER BY grp, name, ip`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []Host
	for rows.Next() {
		var h Host
		var encSecret, encPass string
		if err := rows.Scan(&h.ID, &h.Group, &h.Name, &h.IP, &h.Port, &h.User, &h.AuthType,
			&encSecret, &encPass, &h.JumpID, &h.Note, &h.LastCheck, &h.Fingerprint); err != nil {
			continue
		}
		h.Secret = s.crypto.Decrypt(encSecret)
		h.Passphrase = s.crypto.Decrypt(encPass)
		list = append(list, h)
	}
	return list, nil
}

func (s *SQLStore) DeleteHost(id string) error {
	_, err := s.db.Exec(`DELETE FROM hosts WHERE id = ?`, id)
	return err
}

func (s *SQLStore) UpdateHostLastCheck(id, ts, fp string) {
	_, _ = s.db.Exec(`UPDATE hosts SET last_check = ?, fingerprint = ? WHERE id = ?`, ts, fp, id)
}

func (s *SQLStore) InsertRun(rec RunRecord, keep int) error {
	data, _ := json.Marshal(rec.Results)
	cats, _ := json.Marshal(rec.Categories)
	if rec.TaskType == "" {
		rec.TaskType = "daily"
	}
	_, err := s.db.Exec(`INSERT INTO runs (id, time, trigger_name, task_type, categories, total, online, offline, crit_total, warn_total, ok_total, avg_score, duration_ms, results)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`,
		rec.ID, rec.Time, rec.Trigger, rec.TaskType, string(cats), rec.Total, rec.Online, rec.Offline,
		rec.CritTotal, rec.WarnTotal, rec.OkTotal, rec.AvgScore, rec.DurationMS, string(data))
	if keep > 0 {
		_, _ = s.db.Exec(`DELETE FROM runs WHERE id NOT IN (SELECT id FROM runs ORDER BY time DESC LIMIT ?)`, keep)
	}
	return err
}

func (s *SQLStore) ListRuns(limit int) ([]RunRecord, error) {
	rows, err := s.db.Query(`SELECT id, time, trigger_name, task_type, categories, total, online, offline, crit_total, warn_total, ok_total, avg_score, duration_ms, results
		FROM runs ORDER BY time DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []RunRecord
	for rows.Next() {
		var rec RunRecord
		var resultsJSON, catsJSON string
		if err := rows.Scan(&rec.ID, &rec.Time, &rec.Trigger, &rec.TaskType, &catsJSON, &rec.Total, &rec.Online, &rec.Offline,
			&rec.CritTotal, &rec.WarnTotal, &rec.OkTotal, &rec.AvgScore, &rec.DurationMS, &resultsJSON); err != nil {
			continue
		}
		if rec.TaskType == "" {
			rec.TaskType = "daily"
		}
		_ = json.Unmarshal([]byte(catsJSON), &rec.Categories)
		_ = json.Unmarshal([]byte(resultsJSON), &rec.Results)
		list = append(list, rec)
	}
	return list, nil
}

func (s *SQLStore) GetRun(id string) (RunRecord, error) {
	var rec RunRecord
	var resultsJSON, catsJSON string
	err := s.db.QueryRow(`SELECT id, time, trigger_name, task_type, categories, total, online, offline, crit_total, warn_total, ok_total, avg_score, duration_ms, results
		FROM runs WHERE id = ?`, id).Scan(&rec.ID, &rec.Time, &rec.Trigger, &rec.TaskType, &catsJSON, &rec.Total, &rec.Online, &rec.Offline,
		&rec.CritTotal, &rec.WarnTotal, &rec.OkTotal, &rec.AvgScore, &rec.DurationMS, &resultsJSON)
	if err != nil {
		return rec, err
	}
	if rec.TaskType == "" {
		rec.TaskType = "daily"
	}
	_ = json.Unmarshal([]byte(catsJSON), &rec.Categories)
	_ = json.Unmarshal([]byte(resultsJSON), &rec.Results)
	return rec, nil
}

func (s *SQLStore) DeleteRun(id string) error {
	_, err := s.db.Exec(`DELETE FROM runs WHERE id = ?`, id)
	return err
}

func (s *SQLStore) SaveSchedule(t ScheduleTask) error {
	if t.ID == "" {
		t.ID = newID("sch_")
	}
	enabled := 0
	if t.Enabled {
		enabled = 1
	}
	if t.Mode == "" {
		t.Mode = "interval"
	}
	if t.TaskType == "" {
		t.TaskType = "daily"
	}
	if t.CheckMode == "" {
		t.CheckMode = "snapshot"
	}
	if t.IntervalMin < 5 {
		t.IntervalMin = 60
	}
	if t.DailyAt == "" {
		t.DailyAt = "02:00"
	}
	hostIDsJSON, _ := json.Marshal(t.HostIDs)
	catsJSON, _ := json.Marshal(t.Categories)
	_, err := s.db.Exec(`INSERT INTO schedules (id, name, enabled, task_type, check_mode, mode, interval_min, daily_at, host_ids, categories, last_run, next_run, last_status)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET name=excluded.name, enabled=excluded.enabled, task_type=excluded.task_type,
			check_mode=excluded.check_mode, mode=excluded.mode, interval_min=excluded.interval_min, daily_at=excluded.daily_at,
			host_ids=excluded.host_ids, categories=excluded.categories, last_run=excluded.last_run,
			next_run=excluded.next_run, last_status=excluded.last_status`,
		t.ID, t.Name, enabled, t.TaskType, t.CheckMode, t.Mode, t.IntervalMin, t.DailyAt,
		string(hostIDsJSON), string(catsJSON), t.LastRun, t.NextRun, t.LastStatus)
	return err
}

func (s *SQLStore) ListSchedules() ([]ScheduleTask, error) {
	rows, err := s.db.Query(`SELECT id, name, enabled, task_type, check_mode, mode, interval_min, daily_at, host_ids, categories, last_run, next_run, last_status
		FROM schedules ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []ScheduleTask
	for rows.Next() {
		var t ScheduleTask
		var enabled int
		var hostIDsJSON, catsJSON string
		if err := rows.Scan(&t.ID, &t.Name, &enabled, &t.TaskType, &t.CheckMode, &t.Mode, &t.IntervalMin, &t.DailyAt,
			&hostIDsJSON, &catsJSON, &t.LastRun, &t.NextRun, &t.LastStatus); err != nil {
			continue
		}
		t.Enabled = enabled != 0
		if t.TaskType == "" {
			t.TaskType = "daily"
		}
		_ = json.Unmarshal([]byte(hostIDsJSON), &t.HostIDs)
		_ = json.Unmarshal([]byte(catsJSON), &t.Categories)
		list = append(list, t)
	}
	return list, nil
}

func (s *SQLStore) DeleteSchedule(id string) error {
	_, err := s.db.Exec(`DELETE FROM schedules WHERE id = ?`, id)
	return err
}

func (s *SQLStore) UpdateScheduleRuntime(id, lastRun, nextRun, lastStatus string) {
	_, _ = s.db.Exec(`UPDATE schedules SET last_run=?, next_run=?, last_status=? WHERE id=?`, lastRun, nextRun, lastStatus, id)
}

func (s *SQLStore) SaveTicket(t FixTicket) error {
	if t.ID == "" {
		t.ID = newID("tk_")
	}
	if t.UpdatedAt == "" {
		t.UpdatedAt = time.Now().Format("2006-01-02 15:04:05")
	}
	if t.Status == "" {
		t.Status = "open"
	}
	_, err := s.db.Exec(`INSERT INTO tickets (id, host_key, host_name, check_id, title, level, status, reviewer, note, updated_at)
		VALUES (?,?,?,?,?,?,?,?,?,?)
		ON CONFLICT(id) DO UPDATE SET host_key=excluded.host_key, host_name=excluded.host_name,
			check_id=excluded.check_id, title=excluded.title, level=excluded.level, status=excluded.status,
			reviewer=excluded.reviewer, note=excluded.note, updated_at=excluded.updated_at`,
		t.ID, t.HostKey, t.HostName, t.CheckID, t.Title, t.Level, t.Status, t.Reviewer, t.Note, t.UpdatedAt)
	return err
}

func (s *SQLStore) ListTickets() ([]FixTicket, error) {
	rows, err := s.db.Query(`SELECT id, host_key, host_name, check_id, title, level, status, reviewer, note, updated_at
		FROM tickets ORDER BY updated_at DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var list []FixTicket
	for rows.Next() {
		var t FixTicket
		if err := rows.Scan(&t.ID, &t.HostKey, &t.HostName, &t.CheckID, &t.Title, &t.Level, &t.Status,
			&t.Reviewer, &t.Note, &t.UpdatedAt); err != nil {
			continue
		}
		list = append(list, t)
	}
	return list, nil
}

// ---------------------- SSH 连接 ----------------------

type sshSessionWrap struct {
	target      *ssh.Client
	jump        *ssh.Client
	fingerprint string
}

func (w *sshSessionWrap) Close() {
	if w.target != nil {
		_ = w.target.Close()
	}
	if w.jump != nil {
		_ = w.jump.Close()
	}
}

func expandPath(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func buildSSHConfig(h Host, timeout time.Duration, fpOut *string) (*ssh.ClientConfig, error) {
	if h.User == "" {
		h.User = "sysadmin"
	}
	var auths []ssh.AuthMethod
	switch h.AuthType {
	case "password":
		if h.Secret == "" {
			return nil, errors.New("未填写登录密码")
		}
		auths = append(auths, ssh.Password(h.Secret))
		auths = append(auths, ssh.KeyboardInteractive(func(user, instruction string, questions []string, echos []bool) ([]string, error) {
			ans := make([]string, len(questions))
			for i := range questions {
				ans[i] = h.Secret
			}
			return ans, nil
		}))
	case "key_file", "key_text":
		var keyBytes []byte
		if h.AuthType == "key_file" {
			kp := expandPath(h.Secret)
			if kp == "" {
				home, _ := os.UserHomeDir()
				kp = filepath.Join(home, ".ssh", "id_rsa")
			}
			b, err := os.ReadFile(kp)
			if err != nil {
				return nil, fmt.Errorf("读取私钥文件失败 (%s): %w", kp, err)
			}
			keyBytes = b
		} else {
			if strings.TrimSpace(h.Secret) == "" {
				return nil, errors.New("未填写私钥内容")
			}
			normalized := strings.ReplaceAll(h.Secret, "\r\n", "\n")
			keyBytes = []byte(strings.TrimSpace(normalized) + "\n")
		}
		var signer ssh.Signer
		var err error
		if h.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase(keyBytes, []byte(h.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey(keyBytes)
		}
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 私钥失败: %w", err)
		}
		auths = append(auths, ssh.PublicKeys(signer))
	default:
		return nil, fmt.Errorf("不支持的认证方式: %s", h.AuthType)
	}

	return &ssh.ClientConfig{
		User: h.User,
		Auth: auths,
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			if fpOut != nil {
				*fpOut = ssh.FingerprintSHA256(key)
			}
			return nil
		},
		Timeout: timeout,
	}, nil
}

func dialSSH(h Host, hostMap map[string]Host, timeout time.Duration) (*sshSessionWrap, error) {
	if h.Port <= 0 {
		h.Port = 22
	}
	var fp string
	cfg, err := buildSSHConfig(h, timeout, &fp)
	if err != nil {
		return nil, err
	}
	addr := net.JoinHostPort(h.IP, strconv.Itoa(h.Port))

	if h.JumpID != "" && h.JumpID != h.ID {
		jumpHost, ok := hostMap[h.JumpID]
		if !ok {
			return nil, fmt.Errorf("未找到跳板机 (ID=%s)", h.JumpID)
		}
		var jfp string
		jumpCfg, err := buildSSHConfig(jumpHost, timeout, &jfp)
		if err != nil {
			return nil, fmt.Errorf("跳板机配置错误: %w", err)
		}
		if jumpHost.Port <= 0 {
			jumpHost.Port = 22
		}
		jumpAddr := net.JoinHostPort(jumpHost.IP, strconv.Itoa(jumpHost.Port))
		jumpClient, err := ssh.Dial("tcp", jumpAddr, jumpCfg)
		if err != nil {
			return nil, fmt.Errorf("连接跳板机 %s 失败: %w", jumpHost.Name, err)
		}
		rawConn, err := jumpClient.Dial("tcp", addr)
		if err != nil {
			_ = jumpClient.Close()
			return nil, fmt.Errorf("经跳板机访问 %s 失败: %w", addr, err)
		}
		_ = rawConn.SetDeadline(time.Now().Add(timeout))
		ncc, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
		_ = rawConn.SetDeadline(time.Time{})
		if err != nil {
			_ = rawConn.Close()
			_ = jumpClient.Close()
			return nil, fmt.Errorf("目标机 SSH 握手失败: %w", err)
		}
		return &sshSessionWrap{target: ssh.NewClient(ncc, chans, reqs), jump: jumpClient, fingerprint: fp}, nil
	}

	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, err
	}
	return &sshSessionWrap{target: client, fingerprint: fp}, nil
}

func runRemoteScript(client *ssh.Client, script string, timeout time.Duration) (string, string, error) {
	sess, err := client.NewSession()
	if err != nil {
		return "", "", err
	}
	defer sess.Close()
	var stdout, stderr bytes.Buffer
	sess.Stdin = strings.NewReader(script)
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	timer := time.AfterFunc(timeout, func() { _ = sess.Close() })
	defer timer.Stop()
	err = sess.Run("sh -s")
	return stdout.String(), stderr.String(), err
}

// ---------------------- 指标解析与评估 ----------------------

var (
	reSection = regexp.MustCompile(`^===([A-Z0-9_]+)===$`)
	reListen  = regexp.MustCompile(`^(0\.0\.0\.0|\*|\[::\]|::):(\d+)$`)
	reSplitKV = regexp.MustCompile(`[\s=]+`)
)

func parseSections(raw string) map[string][]string {
	out := make(map[string][]string)
	cur := ""
	for _, line := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		if m := reSection.FindStringSubmatch(trimmed); len(m) == 2 {
			cur = m[1]
			out[cur] = []string{}
			continue
		}
		if cur != "" {
			out[cur] = append(out[cur], line)
		}
	}
	return out
}

func parseKV(lines []string) map[string]string {
	m := make(map[string]string)
	for _, line := range lines {
		if k, v, ok := strings.Cut(line, "="); ok {
			m[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return m
}

func parseFloat(s string, def float64) float64 {
	v, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil {
		return def
	}
	return v
}

func parseInt(s string, def int) int { return int(parseFloat(s, float64(def))) }
func round1(v float64) float64       { return float64(int(v*10+0.5)) / 10 }

// 日常巡检默认 9 项
var dailyCategories = []string{"sys", "cpu", "mem", "disk", "net", "service", "log", "sec", "config"}

// 等保三级合规 5 大控制域
var complianceCategories = []string{"ident", "access", "audit", "intrusion", "mgmt"}

func evaluateHost(h Host, raw string, th Thresholds, latencyMS int64, fp string, taskType string, catSet map[string]bool) HostResult {
	sec := parseSections(raw)
	sysKV := parseKV(sec["SYS"])
	memKV := parseKV(sec["MEM"])
	svcKV := parseKV(sec["SEC_SVC"])
	cfgKV := parseKV(sec["CONFIG_BASIC"])

	if taskType == "" {
		taskType = "daily"
	}
	want := func(c string) bool {
		if len(catSet) == 0 {
			return true
		}
		return catSet[c]
	}

	cores := parseInt(sysKV["CPU_CORES"], 1)
	if cores < 1 {
		cores = 1
	}
	cpuPct, iowPct := 0.0, 0.0
	if len(sec["CPU_USAGE"]) > 0 {
		fields := strings.Fields(sec["CPU_USAGE"][0])
		if len(fields) >= 1 {
			cpuPct = parseFloat(fields[0], 0)
		}
		if len(fields) >= 2 {
			iowPct = parseFloat(fields[1], 0)
		}
	}

	loadFields := strings.Fields(sysKV["LOAD"])
	load1m := 0.0
	loadStr := "N/A"
	if len(loadFields) >= 1 {
		load1m = parseFloat(loadFields[0], 0)
		end := len(loadFields)
		if end > 3 {
			end = 3
		}
		loadStr = strings.Join(loadFields[:end], " / ")
	}

	memFields := strings.Fields(memKV["MEM"])
	memTotal, memUsed, memAvail := 0, 0, 0
	if len(memFields) >= 2 {
		memTotal = parseInt(memFields[0], 0)
		memUsed = parseInt(memFields[1], 0)
	}
	if len(memFields) >= 3 {
		memAvail = parseInt(memFields[2], 0)
	}
	memPct := 0.0
	if memTotal > 0 {
		realUsed := memUsed
		if memAvail > 0 && memAvail <= memTotal {
			realUsed = memTotal - memAvail
		}
		memPct = round1(float64(realUsed) * 100.0 / float64(memTotal))
	}

	swapFields := strings.Fields(memKV["SWAP"])
	swapTotal, swapUsed := 0, 0
	if len(swapFields) >= 2 {
		swapTotal = parseInt(swapFields[0], 0)
		swapUsed = parseInt(swapFields[1], 0)
	}
	swapPct := 0.0
	if swapTotal > 0 {
		swapPct = round1(float64(swapUsed) * 100.0 / float64(swapTotal))
	}

	disks := []DiskInfo{}
	maxDiskPct := 0
	for _, line := range sec["DISK"] {
		parts := strings.Split(line, "|")
		if len(parts) == 6 {
			pct := parseInt(strings.TrimSuffix(parts[4], "%"), 0)
			if pct > maxDiskPct {
				maxDiskPct = pct
			}
			disks = append(disks, DiskInfo{FS: parts[0], Size: parts[1], Used: parts[2], Avail: parts[3], Pct: pct, Mount: parts[5]})
		}
	}

	maxInodePct := 0
	var highInodes []string
	for _, line := range sec["INODE"] {
		parts := strings.Split(line, "|")
		if len(parts) == 3 {
			pct := parseInt(strings.TrimSuffix(parts[1], "%"), 0)
			if pct > maxInodePct {
				maxInodePct = pct
			}
			if float64(pct) >= th.DiskWarn {
				highInodes = append(highInodes, fmt.Sprintf("%s(%d%%)", parts[2], pct))
			}
		}
	}

	var failedSvcs []string
	for _, s := range sec["FAILED_SVC"] {
		if t := strings.TrimSpace(s); t != "" {
			failedSvcs = append(failedSvcs, t)
		}
	}

	var zombies []string
	for _, s := range sec["ZOMBIE"] {
		if t := strings.TrimSpace(s); t != "" {
			zombies = append(zombies, t)
		}
	}

	checks := []CheckItem{}
	addCheck := func(id, cat, domain, title, level, detail, advice string) {
		checks = append(checks, CheckItem{ID: id, Cat: cat, Domain: domain, Title: title, Level: level, Detail: detail, Advice: advice})
	}

	// ============ 日常巡检评估（taskType == "daily"） ============
	if taskType == "daily" {
		if want("sys") {
			addCheck("D01", "系统", "", "基础系统信息", "OK",
				fmt.Sprintf("主机 %s | %s | 内核 %s | %s | 运行 %s | 进程数 %s",
					sysKV["HOSTNAME"], sysKV["OS"], sysKV["KERNEL"], sysKV["ARCH"], sysKV["UPTIME"], sysKV["PROCS"]),
				"")
		}
		if want("cpu") {
			switch {
			case cpuPct >= th.CPUCrit:
				addCheck("D02", "CPU", "", "CPU 使用率", "CRIT", fmt.Sprintf("%.1f%% (严重阈值 %.0f%%)", cpuPct, th.CPUCrit), "排查高负载进程: top -bn1 | head -n 20")
			case cpuPct >= th.CPUWarn:
				addCheck("D02", "CPU", "", "CPU 使用率", "WARN", fmt.Sprintf("%.1f%% (警告阈值 %.0f%%)", cpuPct, th.CPUWarn), "持续观察业务峰值或核查异常进程")
			default:
				addCheck("D02", "CPU", "", "CPU 使用率", "OK", fmt.Sprintf("%.1f%%", cpuPct), "")
			}
			loadRatio := load1m / float64(cores)
			switch {
			case loadRatio >= th.LoadCrit:
				addCheck("D03", "CPU", "", "系统负载 (1m/核数)", "CRIT", fmt.Sprintf("Load=%s, %d核, 比值=%.2f", loadStr, cores, loadRatio), "使用 atop/vmstat 排查 CPU 争抢或 IO 阻塞")
			case loadRatio >= th.LoadWarn:
				addCheck("D03", "CPU", "", "系统负载 (1m/核数)", "WARN", fmt.Sprintf("Load=%s, %d核, 比值=%.2f", loadStr, cores, loadRatio), "关注系统并发压力")
			default:
				addCheck("D03", "CPU", "", "系统负载 (1m/核数)", "OK", fmt.Sprintf("Load=%s (%d核)", loadStr, cores), "")
			}
			if iowPct >= 20 {
				addCheck("D04", "CPU", "", "CPU IO Wait", "WARN", fmt.Sprintf("iowait=%.1f%%", iowPct), "检查磁盘 IO 压力: iostat -xz 1 3")
			} else {
				addCheck("D04", "CPU", "", "CPU IO Wait", "OK", fmt.Sprintf("iowait=%.1f%%", iowPct), "")
			}
		}
		if want("mem") {
			switch {
			case memPct >= th.MemCrit:
				addCheck("D05", "内存/Swap", "", "内存使用率", "CRIT", fmt.Sprintf("%.1f%% (总量 %dMB)", memPct, memTotal), "排查内存占用前十进程: ps aux --sort=-%mem | head -n 11")
			case memPct >= th.MemWarn:
				addCheck("D05", "内存/Swap", "", "内存使用率", "WARN", fmt.Sprintf("%.1f%% (总量 %dMB)", memPct, memTotal), "评估应用内存限制或扩容")
			default:
				addCheck("D05", "内存/Swap", "", "内存使用率", "OK", fmt.Sprintf("%.1f%% (总量 %dMB)", memPct, memTotal), "")
			}
			if swapPct >= 50 {
				addCheck("D06", "内存/Swap", "", "Swap 使用率", "WARN", fmt.Sprintf("%.1f%% (%d/%dMB)", swapPct, swapUsed, swapTotal), "检查是否存在内存泄漏或物理内存不足")
			} else {
				addCheck("D06", "内存/Swap", "", "Swap 使用率", "OK", fmt.Sprintf("%.1f%% (%d/%dMB)", swapPct, swapUsed, swapTotal), "")
			}
		}
		if want("disk") {
			diskDetail := formatDiskDetail(disks)
			switch {
			case float64(maxDiskPct) >= th.DiskCrit:
				var hot []string
				for _, d := range disks {
					if float64(d.Pct) >= th.DiskCrit {
						hot = append(hot, fmt.Sprintf("%s -> %s (%d%%)", d.FS, d.Mount, d.Pct))
					}
				}
				addCheck("D07", "磁盘/inode/IO", "", "磁盘分区容量", "CRIT",
					fmt.Sprintf("最高 %d%%（告警分区：%s）\n%s", maxDiskPct, strings.Join(hot, ", "), diskDetail),
					"清理过期日志或扩容: du -xh --max-depth=2 /var/log | sort -hr")
			case float64(maxDiskPct) >= th.DiskWarn:
				var hot []string
				for _, d := range disks {
					if float64(d.Pct) >= th.DiskWarn {
						hot = append(hot, fmt.Sprintf("%s -> %s (%d%%)", d.FS, d.Mount, d.Pct))
					}
				}
				addCheck("D07", "磁盘/inode/IO", "", "磁盘分区容量", "WARN",
					fmt.Sprintf("最高 %d%%（告警分区：%s）\n%s", maxDiskPct, strings.Join(hot, ", "), diskDetail),
					"检查日志轮转策略")
			default:
				addCheck("D07", "磁盘/inode/IO", "", "磁盘分区容量", "OK",
					fmt.Sprintf("最高分区 %d%%（共 %d 个分区）\n%s", maxDiskPct, len(disks), diskDetail), "")
			}
			if len(highInodes) > 0 {
				addCheck("D08", "磁盘/inode/IO", "", "磁盘 Inode 使用率", "WARN", "偏高分区: "+strings.Join(highInodes, ", "), "排查海量小文件目录")
			} else {
				addCheck("D08", "磁盘/inode/IO", "", "磁盘 Inode 使用率", "OK", fmt.Sprintf("最高 %d%%", maxInodePct), "")
			}
			var roList []string
			for _, m := range sec["RO_MOUNTS"] {
				if t := strings.TrimSpace(m); t != "" {
					roList = append(roList, t)
				}
			}
			if len(roList) > 0 {
				addCheck("D09", "磁盘/inode/IO", "", "只读挂载检查", "WARN", "只读挂载点: "+strings.Join(roList, ", "), "确认是否为预期只读挂载，防止业务写入失败")
			} else {
				addCheck("D09", "磁盘/inode/IO", "", "只读挂载检查", "OK", "未发现异常只读挂载", "")
			}
		}
		if want("net") {
			var netErrs []string
			for _, line := range sec["NET_DEV"] {
				if t := strings.TrimSpace(line); t != "" {
					netErrs = append(netErrs, t)
				}
			}
			if len(netErrs) > 0 {
				addCheck("D10", "网络/端口", "", "网卡错包/丢包", "WARN", strings.Join(netErrs, "; "), "检查网卡协商速率及交换机端口: ethtool -S <dev>")
			} else {
				addCheck("D10", "网络/端口", "", "网卡错包/丢包", "OK", "网卡无 RX/TX 错包", "")
			}
			listenCnt := 0
			for _, line := range sec["LISTEN"] {
				if strings.TrimSpace(line) != "" {
					listenCnt++
				}
			}
			addCheck("D11", "网络/端口", "", "监听端口与连接", "OK", fmt.Sprintf("监听项 %d 个；连接状态: %s", listenCnt, strings.Join(sec["CONN_STAT"], " | ")), "")
		}
		if want("service") {
			if len(failedSvcs) > 0 {
				show := failedSvcs
				if len(show) > 6 {
					show = show[:6]
				}
				addCheck("D12", "服务/进程", "", "Systemd 失败服务", "WARN", fmt.Sprintf("共 %d 个: %s", len(failedSvcs), strings.Join(show, ", ")), "执行 systemctl status <服务名> 排查原因")
			} else {
				addCheck("D12", "服务/进程", "", "Systemd 失败服务", "OK", "无失败服务", "")
			}
			if len(zombies) > 0 {
				addCheck("D13", "服务/进程", "", "僵尸进程检查", "WARN", fmt.Sprintf("发现 %d 个僵尸进程: %s", len(zombies), strings.Join(zombies, ", ")), "定位父进程并重启/回收")
			} else {
				addCheck("D13", "服务/进程", "", "僵尸进程检查", "OK", "无僵尸进程", "")
			}
		}
		if want("log") {
			var oomList []string
			for _, line := range sec["OOM_EVENTS"] {
				if t := strings.TrimSpace(line); t != "" {
					oomList = append(oomList, t)
				}
			}
			if len(oomList) > 0 {
				addCheck("D14", "日志", "", "OOM Killer 事件", "CRIT", strings.Join(oomList, " | "), "核查内存瓶颈并调整应用内存限制")
			} else {
				addCheck("D14", "日志", "", "OOM Killer 事件", "OK", "未检测到近期 OOM 事件", "")
			}
			errLines := 0
			for _, l := range sec["SYS_ERR_LOG"] {
				if strings.TrimSpace(l) != "" {
					errLines++
				}
			}
			if errLines > 5 {
				addCheck("D15", "日志", "", "近期系统错误日志", "WARN", fmt.Sprintf("journalctl err 最近发现 %d 行", errLines), "执行 journalctl -p err -n 50 排查")
			} else {
				addCheck("D15", "日志", "", "近期系统错误日志", "OK", fmt.Sprintf("近期错误日志 %d 行；/var/log 大小 %s", errLines, strings.Join(sec["LOG_SIZE"], "")), "")
			}
		}
		if want("sec") {
			logged := len(sec["LOGGED_USERS"])
			failedLogins := parseInt(strings.Join(sec["FAILED_LOGINS"], ""), 0)
			lvl := "OK"
			if failedLogins >= 10 {
				lvl = "WARN"
			}
			addCheck("D16", "安全", "", "登录会话与失败登录", lvl,
				fmt.Sprintf("当前登录 %d 个会话；最近失败登录记录 %d 条", logged, failedLogins),
				func() string {
					if failedLogins >= 10 {
						return "排查异常登录来源: lastb -n 30"
					}
					return ""
				}())
		}
		if want("config") {
			ntpOK := cfgKV["ntp_sync"] == "yes" || svcKV["chronyd"] == "active" || svcKV["ntpd"] == "active"
			if !ntpOK {
				addCheck("D17", "配置", "", "时钟同步", "WARN", fmt.Sprintf("ntp_sync=%s, chronyd=%s", cfgKV["ntp_sync"], svcKV["chronyd"]), "systemctl enable --now chronyd && chronyc makestep")
			} else {
				addCheck("D17", "配置", "", "时钟同步", "OK", fmt.Sprintf("已同步 (ntp_sync=%s)", cfgKV["ntp_sync"]), "")
			}
			ulimitN := parseInt(cfgKV["ulimit_n"], 0)
			if ulimitN > 0 && ulimitN < 1024 {
				addCheck("D18", "配置", "", "文件句柄限制", "WARN", fmt.Sprintf("ulimit -n = %d", ulimitN), "在 /etc/security/limits.conf 提升 nofile 限制")
			} else {
				addCheck("D18", "配置", "", "文件句柄限制", "OK", fmt.Sprintf("ulimit -n=%d, file-nr=%s", ulimitN, cfgKV["file_nr"]), "")
			}
		}
	}

	// ============ 等保三级合规评估（taskType == "compliance"） ============
	if taskType == "compliance" {
		if want("ident") {
			// S01 UID 0
			var uid0 []string
			for _, u := range sec["UID0"] {
				if t := strings.TrimSpace(u); t != "" {
					uid0 = append(uid0, t)
				}
			}
			if len(uid0) > 0 {
				addCheck("S01", "身份鉴别", "身份鉴别", "非 root 的 UID 0 特权账户", "CRIT", "发现特权账户: "+strings.Join(uid0, ", "), "立即核查并锁定非法账号: usermod -L <user>")
			} else {
				addCheck("S01", "身份鉴别", "身份鉴别", "非 root 的 UID 0 特权账户", "OK", "仅 root 拥有 UID 0", "")
			}

			// S02 系统内置账户可登录 Shell（忽略 sysadmin）
			var sysAccts []string
			for _, a := range sec["SYS_ACCTS"] {
				if t := strings.TrimSpace(a); t != "" {
					sysAccts = append(sysAccts, t)
				}
			}
			if len(sysAccts) > 0 {
				show := sysAccts
				if len(show) > 6 {
					show = show[:6]
				}
				addCheck("S02", "身份鉴别", "身份鉴别", "系统内置账户可登录 Shell", "WARN", fmt.Sprintf("共 %d 个: %s", len(sysAccts), strings.Join(show, ", ")), "禁用非必要系统账号登录: usermod -s /sbin/nologin <user>")
			} else {
				addCheck("S02", "身份鉴别", "身份鉴别", "系统内置账户可登录 Shell", "OK", "系统账户均不可交互登录（已按要求忽略 sysadmin）", "")
			}

			// SSH 配置
			sshdCfg := make(map[string]string)
			for _, line := range sec["SSHD"] {
				parts := reSplitKV.Split(strings.TrimSpace(line), 2)
				if len(parts) == 2 {
					sshdCfg[parts[0]] = parts[1]
				}
			}
			if len(sshdCfg) == 0 {
				addCheck("S04", "身份鉴别", "身份鉴别", "SSH 安全配置核查", "WARN", "未获取到 sshd 配置（可能无权限）", "使用有 sshd -T 权限的账号复核")
			} else {
				if sshdCfg["permitemptypasswords"] == "yes" {
					addCheck("S04", "身份鉴别", "身份鉴别", "SSH 禁止空密码登录", "CRIT", "PermitEmptyPasswords=yes", "sed -i 's/^#*PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config && systemctl reload sshd")
				} else {
					v := sshdCfg["permitemptypasswords"]
					if v == "" {
						v = "no"
					}
					addCheck("S04", "身份鉴别", "身份鉴别", "SSH 禁止空密码登录", "OK", "PermitEmptyPasswords="+v, "")
				}

				rootLogin := sshdCfg["permitrootlogin"]
				pwdAuth := sshdCfg["passwordauthentication"]
				if rootLogin == "yes" {
					addCheck("S05", "身份鉴别", "身份鉴别", "SSH Root 直接登录", "WARN", fmt.Sprintf("PermitRootLogin=yes, PasswordAuthentication=%s", pwdAuth), "sed -i 's/^#*PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config && systemctl reload sshd")
				} else {
					addCheck("S05", "身份鉴别", "身份鉴别", "SSH Root 直接登录", "OK", fmt.Sprintf("PermitRootLogin=%s, PasswordAuthentication=%s", rootLogin, pwdAuth), "")
				}

				alive := parseInt(sshdCfg["clientaliveinterval"], 0)
				if alive <= 0 || alive > 900 {
					addCheck("S06", "身份鉴别", "身份鉴别", "SSH 会话空闲超时", "WARN", fmt.Sprintf("ClientAliveInterval=%ds", alive), "echo 'ClientAliveInterval 300' >> /etc/ssh/sshd_config && systemctl reload sshd")
				} else {
					addCheck("S06", "身份鉴别", "身份鉴别", "SSH 会话空闲超时", "OK", fmt.Sprintf("ClientAliveInterval=%ds", alive), "")
				}
			}

			// S07 口令有效期
			passMax := 99999
			for _, line := range sec["PASS_POLICY"] {
				fields := strings.Fields(line)
				if len(fields) >= 2 && fields[0] == "PASS_MAX_DAYS" {
					passMax = parseInt(fields[1], 99999)
				}
			}
			if passMax > 180 {
				addCheck("S07", "身份鉴别", "身份鉴别", "口令最大有效期", "WARN", fmt.Sprintf("PASS_MAX_DAYS=%d 天", passMax), "在 /etc/login.defs 中将 PASS_MAX_DAYS 调整为 90~180")
			} else {
				addCheck("S07", "身份鉴别", "身份鉴别", "口令最大有效期", "OK", fmt.Sprintf("PASS_MAX_DAYS=%d 天", passMax), "")
			}

			// 登录失败锁定（等保三级增强项）
			lockCfg := strings.Join(sec["FAIL_LOCK"], "; ")
			if strings.TrimSpace(lockCfg) == "" {
				addCheck("S07B", "身份鉴别", "身份鉴别", "登录失败处理策略", "WARN", "未检测到 pam_faillock/pam_tally2 配置", "配置 pam_faillock：连续 3 次失败锁定 5 分钟（deny=3 unlock_time=300）")
			} else {
				addCheck("S07B", "身份鉴别", "身份鉴别", "登录失败处理策略", "OK", "已配置: "+lockCfg, "")
			}
		}

		if want("access") {
			// S03 敏感文件权限
			var badPerms []string
			for _, line := range sec["PERM"] {
				modeStr, fpath, ok := strings.Cut(strings.TrimSpace(line), ":")
				if !ok {
					continue
				}
				mode, err := strconv.ParseInt(modeStr, 8, 64)
				if err != nil {
					continue
				}
				if strings.HasSuffix(fpath, "shadow") || strings.HasSuffix(fpath, "shadow-") ||
					strings.HasSuffix(fpath, "gshadow") || strings.HasSuffix(fpath, "gshadow-") {
					if (mode & 0137) != 0 {
						badPerms = append(badPerms, fmt.Sprintf("%s(%s)", fpath, modeStr))
					}
				} else if strings.HasSuffix(fpath, "sshd_config") {
					if (mode & 0022) != 0 {
						badPerms = append(badPerms, fmt.Sprintf("%s(%s)", fpath, modeStr))
					}
				} else if (mode & 0133) != 0 {
					badPerms = append(badPerms, fmt.Sprintf("%s(%s)", fpath, modeStr))
				}
			}
			if len(badPerms) > 0 {
				addCheck("S03", "访问控制", "访问控制", "敏感账户/配置文件权限", "CRIT", "权限过宽: "+strings.Join(badPerms, ", "), "chmod 644 /etc/passwd /etc/group && chmod 600 /etc/shadow /etc/gshadow && chmod 600 /etc/ssh/sshd_config")
			} else {
				addCheck("S03", "访问控制", "访问控制", "敏感账户/配置文件权限", "OK", "passwd/shadow/group/gshadow/sshd_config 权限合规", "")
			}

			// 空口令账户
			var emptyPwd []string
			for _, a := range sec["EMPTY_PWD_ACCTS"] {
				if t := strings.TrimSpace(a); t != "" {
					emptyPwd = append(emptyPwd, t)
				}
			}
			if len(emptyPwd) > 0 {
				addCheck("S03B", "访问控制", "访问控制", "空口令账户检查", "CRIT", "发现空口令账户: "+strings.Join(emptyPwd, ", "), "passwd -l <user> 或设置强口令")
			} else {
				addCheck("S03B", "访问控制", "访问控制", "空口令账户检查", "OK", "未发现空口令账户", "")
			}

			// sudo 权限分离
			var sudoRisk []string
			for _, line := range sec["SUDOERS_RISK"] {
				if t := strings.TrimSpace(line); t != "" {
					sudoRisk = append(sudoRisk, t)
				}
			}
			if len(sudoRisk) > 0 {
				addCheck("S03C", "访问控制", "访问控制", "sudo 权限分离检查", "WARN", "存在宽泛 sudo 规则: "+strings.Join(sudoRisk, "; "), "按运维/安全/审计角色拆分 sudo 权限，避免简单 ALL=(ALL) NOPASSWD: ALL")
			} else {
				addCheck("S03C", "访问控制", "访问控制", "sudo 权限分离检查", "OK", "未发现除 sysadmin 外的宽泛 NOPASSWD/ALL 规则（已默认允许 sysadmin 免密 sudo）", "")
			}

			// umask
			umaskVal := strings.Join(sec["UMASK"], "")
			if umaskVal == "" || !strings.Contains(umaskVal, "027") && !strings.Contains(umaskVal, "077") {
				addCheck("S03D", "访问控制", "访问控制", "默认 umask 策略", "WARN", fmt.Sprintf("login.defs: %s", umaskVal), "在 /etc/login.defs 设置 UMASK 027 或更严格")
			} else {
				addCheck("S03D", "访问控制", "访问控制", "默认 umask 策略", "OK", umaskVal, "")
			}
		}

		if want("audit") {
			auditOK := svcKV["auditd"] == "active"
			logOK := svcKV["journald"] == "active"
			if !auditOK || !logOK {
				addCheck("S09", "安全审计", "安全审计", "审计与系统日志服务", "WARN", fmt.Sprintf("auditd=%s, journald=%s", svcKV["auditd"], svcKV["journald"]), "systemctl enable --now auditd systemd-journald")
			} else {
				addCheck("S09", "安全审计", "安全审计", "审计与系统日志服务", "OK", "auditd=active, systemd-journald=active", "")
			}
			rules := parseInt(svcKV["audit_rules"], 0)
			if rules == 0 {
				addCheck("S09B", "安全审计", "安全审计", "审计规则覆盖", "WARN", "auditctl -l 规则数为 0", "配置审计规则覆盖文件删除、sudoers 变更、用户/用户组修改")
			} else {
				addCheck("S09B", "安全审计", "安全审计", "审计规则覆盖", "OK", fmt.Sprintf("已配置 %d 条审计规则", rules), "")
			}
		}

		if want("intrusion") {
			// 防火墙
			fwOn := svcKV["firewalld"] == "active" || svcKV["ufw"] == "active" || parseInt(svcKV["iptables_rules"], 0) > 3
			selinux := svcKV["selinux"]
			if selinux == "" {
				selinux = "N/A"
			}
			if !fwOn {
				addCheck("S08", "入侵防范", "入侵防范", "主机防火墙状态", "WARN", fmt.Sprintf("firewalld=%s, ufw=%s, SELinux=%s", svcKV["firewalld"], svcKV["ufw"], selinux), "systemctl enable --now firewalld")
			} else {
				addCheck("S08", "入侵防范", "入侵防范", "主机防火墙状态", "OK", fmt.Sprintf("已启用 (firewalld=%s, ufw=%s, SELinux=%s, AppArmor=%s)", svcKV["firewalld"], svcKV["ufw"], selinux, svcKV["apparmor"]), "")
			}

			// 遗留高危服务
			var dangerSvcs []string
			for _, s := range sec["DANGER_SVC"] {
				if t := strings.TrimSpace(s); t != "" {
					dangerSvcs = append(dangerSvcs, t)
				}
			}
			if len(dangerSvcs) > 0 {
				addCheck("S11", "入侵防范", "入侵防范", "高危遗留服务", "CRIT", "已启用: "+strings.Join(dangerSvcs, ", "), "systemctl disable --now <服务名>")
			} else {
				addCheck("S11", "入侵防范", "入侵防范", "高危遗留服务", "OK", "未启用 telnet/rsh/tftp 等高危服务", "")
			}

			// 高危端口全网监听
			exposedSet := map[string]bool{}
			var exposed []string
			dockerExposed := false
			for _, line := range sec["LISTEN"] {
				fields := strings.Fields(line)
				if len(fields) < 2 {
					continue
				}
				if m := reListen.FindStringSubmatch(fields[1]); len(m) == 3 {
					portNum, _ := strconv.Atoi(m[2])
					if svcName, ok := highRiskPorts[portNum]; ok {
						label := fmt.Sprintf("%d(%s)", portNum, svcName)
						if !exposedSet[label] {
							exposedSet[label] = true
							exposed = append(exposed, label)
							if portNum == 2375 {
								dockerExposed = true
							}
						}
					}
				}
			}
			if len(exposed) > 0 {
				lvl := "WARN"
				if dockerExposed {
					lvl = "CRIT"
				}
				addCheck("S12", "入侵防范", "入侵防范", "数据库/中间件全网监听", lvl, "监听 0.0.0.0/:: : "+strings.Join(exposed, ", "), "绑定内网地址并配置防火墙源 IP 白名单")
			} else {
				addCheck("S12", "入侵防范", "入侵防范", "数据库/中间件全网监听", "OK", "未发现高危中间件端口暴露至全网", "")
			}

			// SSH 源地址限制
			allowUsers := ""
			for _, line := range sec["SSHD"] {
				if strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "allowusers") || strings.HasPrefix(strings.ToLower(strings.TrimSpace(line)), "denyusers") {
					allowUsers += line + "; "
				}
			}
			if strings.TrimSpace(allowUsers) == "" {
				addCheck("S13", "入侵防范", "入侵防范", "SSH 访问源地址限制", "WARN", "未配置 AllowUsers/DenyUsers 或 hosts.allow 限制", "在 sshd_config 配置 AllowUsers 限定来源，或使用防火墙白名单")
			} else {
				addCheck("S13", "入侵防范", "入侵防范", "SSH 访问源地址限制", "OK", allowUsers, "")
			}
		}

		if want("mgmt") {
			// 等保三级集中管控要求：时间同步（rsyslog 远端采集与 514 集中日志汇聚已独立至 rsyslogs 智能日志服务软件）
			ntpOK := svcKV["chronyd"] == "active" || svcKV["ntpd"] == "active" || cfgKV["ntp_sync"] == "yes"
			if !ntpOK {
				addCheck("S15", "集中管控", "集中管控", "统一时钟同步", "WARN", fmt.Sprintf("chronyd=%s, ntpd=%s, synced=%s", svcKV["chronyd"], svcKV["ntpd"], cfgKV["ntp_sync"]), "systemctl enable --now chronyd")
			} else {
				addCheck("S15", "集中管控", "集中管控", "统一时钟同步", "OK", fmt.Sprintf("chronyd=%s, synced=%s", svcKV["chronyd"], cfgKV["ntp_sync"]), "")
			}
		}
	}

	critCnt, warnCnt, okCnt := 0, 0, 0
	for _, c := range checks {
		switch c.Level {
		case "CRIT":
			critCnt++
		case "WARN":
			warnCnt++
		case "OK":
			okCnt++
		}
	}
	score := 100 - critCnt*15 - warnCnt*5
	if score < 0 {
		score = 0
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

	details := map[string]any{
		"top_procs":      cleanLines(sec["TOP_PROCS"]),
		"listen_ports":   cleanLines(sec["LISTEN"]),
		"conn_stat":      cleanLines(sec["CONN_STAT"]),
		"net_dev_errors": cleanLines(sec["NET_DEV"]),
		"oom_events":     cleanLines(sec["OOM_EVENTS"]),
		"sys_err_log":    cleanLines(sec["SYS_ERR_LOG"]),
		"logged_users":   cleanLines(sec["LOGGED_USERS"]),
		"failed_logins":  parseInt(strings.Join(sec["FAILED_LOGINS"], ""), 0),
		"var_log_size":   strings.Join(cleanLines(sec["LOG_SIZE"]), ""),
		"ntp_sync":       cfgKV["ntp_sync"],
		"ulimit_n":       cfgKV["ulimit_n"],
		"file_nr":        cfgKV["file_nr"],
		"ro_mounts":      cleanLines(sec["RO_MOUNTS"]),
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
		Sys: SysInfo{
			Hostname: hostname,
			OS:       sysKV["OS"],
			Kernel:   sysKV["KERNEL"],
			Arch:     sysKV["ARCH"],
			Uptime:   sysKV["UPTIME"],
			BootTime: sysKV["BOOT_TIME"],
			CPUModel: sysKV["CPU_MODEL"],
			CPUCores: cores,
			Procs:    parseInt(sysKV["PROCS"], 0),
			CronJobs: parseInt(strings.Join(sec["CRON_JOBS"], ""), 0),
		},
		Metrics: Metrics{
			CPUPct:      cpuPct,
			IOWaitPct:   iowPct,
			MemPct:      memPct,
			MemTotalMB:  memTotal,
			SwapPct:     swapPct,
			DiskMaxPct:  maxDiskPct,
			InodeMaxPct: maxInodePct,
			Load:        loadStr,
			Load1m:      load1m,
			ZombieCnt:   len(zombies),
		},
		Disks:   disks,
		Checks:  checks,
		Details: details,
	}
}

func formatDiskDetail(disks []DiskInfo) string {
	if len(disks) == 0 {
		return "未采集到磁盘分区信息"
	}
	lines := make([]string, 0, len(disks))
	for _, d := range disks {
		lines = append(lines, fmt.Sprintf("%s -> %s（容量 %s / 已用 %s / 可用 %s / 使用率 %d%%）",
			d.FS, d.Mount, d.Size, d.Used, d.Avail, d.Pct))
	}
	return strings.Join(lines, "\n")
}

func cleanLines(lines []string) []string {
	var out []string
	for _, l := range lines {
		if t := strings.TrimSpace(l); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func inspectHost(h Host, hostMap map[string]Host, th Thresholds, timeout time.Duration, taskType string, catSet map[string]bool) HostResult {
	start := time.Now()
	wrap, err := dialSSH(h, hostMap, timeout)
	if err != nil {
		return HostResult{
			Key: fmt.Sprintf("%s:%d", h.IP, h.Port), HostID: h.ID, Group: h.Group, Name: h.Name, IP: h.IP, Port: h.Port,
			Status: "FAIL", Reachable: false, Error: err.Error(), CritCnt: 1, Disks: []DiskInfo{}, Checks: []CheckItem{},
		}
	}
	defer wrap.Close()

	stdout, stderr, err := runRemoteScript(wrap.target, collectScript, timeout+20*time.Second)
	if !strings.Contains(stdout, "===SYS===") {
		msg := strings.TrimSpace(stderr)
		if msg == "" && err != nil {
			msg = err.Error()
		}
		if msg == "" {
			msg = "远程采集输出为空"
		}
		return HostResult{
			Key: fmt.Sprintf("%s:%d", h.IP, h.Port), HostID: h.ID, Group: h.Group, Name: h.Name, IP: h.IP, Port: h.Port,
			Status: "FAIL", Reachable: false, Error: msg, Fingerprint: wrap.fingerprint, CritCnt: 1, Disks: []DiskInfo{}, Checks: []CheckItem{},
		}
	}
	return evaluateHost(h, stdout, th, time.Since(start).Milliseconds(), wrap.fingerprint, taskType, catSet)
}

func compareBaseline(cur RunRecord, base *RunRecord) DiffResult {
	res := DiffResult{Worse: []string{}, Better: []string{}}
	if base == nil || base.ID == cur.ID {
		return res
	}
	res.Enabled = true
	res.BaselineID = base.ID
	res.BaselineTime = base.Time

	prevMap := make(map[string]HostResult)
	for _, h := range base.Results {
		prevMap[h.Key] = h
	}
	rank := map[string]int{"OK": 0, "WARN": 1, "CRIT": 2}
	for _, c := range cur.Results {
		old, ok := prevMap[c.Key]
		if !ok || !c.Reachable || !old.Reachable {
			continue
		}
		oldChk := make(map[string]CheckItem)
		for _, item := range old.Checks {
			oldChk[item.ID] = item
		}
		for _, item := range c.Checks {
			oi, ok := oldChk[item.ID]
			if !ok {
				continue
			}
			if rank[item.Level] > rank[oi.Level] {
				res.Worse = append(res.Worse, fmt.Sprintf("%s (%s) [%s] %s: %s -> %s", c.Name, c.IP, item.ID, item.Title, oi.Level, item.Level))
			} else if rank[item.Level] < rank[oi.Level] {
				res.Better = append(res.Better, fmt.Sprintf("%s (%s) [%s] %s: %s -> %s", c.Name, c.IP, item.ID, item.Title, oi.Level, item.Level))
			}
		}
	}
	return res
}

// ---------------------- 安全加固（等保三级在线修改 + sudo 提权） ----------------------

type HardenFix struct {
	Title  string
	Impact string
	Build  func(detail string) string
}

var hardenFixes = map[string]HardenFix{
	"S02": {
		Title:  "禁用非必要系统账户的登录 Shell",
		Impact: "将系统内置账户的登录 Shell 改为 /sbin/nologin（sysadmin 已按要求忽略）。若这些账户被服务或定时任务用于执行命令，可能影响相关业务，请确认后再操作。",
		Build: func(detail string) string {
			users := parseSystemAcctUsers(detail)
			var cmds []string
			for _, u := range users {
				if u == "sysadmin" || u == "" {
					continue
				}
				cmds = append(cmds, "usermod -s /sbin/nologin "+u)
			}
			if len(cmds) == 0 {
				return ""
			}
			return strings.Join(cmds, " && ") + "; echo DONE"
		},
	},
	"S03": {
		Title:  "修正敏感账户/配置文件权限",
		Impact: "调整 /etc/passwd、/etc/shadow、sshd_config 等权限为标准值。正常情况下不影响业务；若存在依赖宽松权限的第三方脚本可能受影响，建议先确认。",
		Build: func(string) string {
			return "chmod 644 /etc/passwd /etc/group && chmod 600 /etc/shadow /etc/gshadow && chmod 600 /etc/ssh/sshd_config && chmod 644 /etc/passwd- /etc/group- 2>/dev/null; chmod 600 /etc/shadow- /etc/gshadow- 2>/dev/null; echo DONE"
		},
	},
	"S04": {
		Title:  "禁止 SSH 空密码登录",
		Impact: "禁止 PermitEmptyPasswords。若存在使用空密码的 SSH 自动化登录/备份任务，修改后将无法连接，请先确认是否为密钥登录。",
		Build: func(string) string {
			return `sed -i 's/^#*PermitEmptyPasswords.*/PermitEmptyPasswords no/' /etc/ssh/sshd_config && (sshd -t && systemctl reload sshd || true); echo DONE`
		},
	},
	"S05": {
		Title:  "限制 SSH Root 直接登录",
		Impact: "将 PermitRootLogin 设为 prohibit-password，root 仅可用密钥登录。若运维依赖 root 密码 SSH 登录将被拒绝，请确保已配置普通用户+sudo 或 root 密钥登录。",
		Build: func(string) string {
			return `sed -i 's/^#*PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config && (sshd -t && systemctl reload sshd || true); echo DONE`
		},
	},
	"S06": {
		Title:  "配置 SSH 会话空闲超时",
		Impact: "空闲会话超过阈值会被自动断开。可能影响长时间交互式操作（如手动执行长任务），建议值不低于 300 秒。",
		Build: func(string) string {
			return `(grep -q '^ClientAliveInterval' /etc/ssh/sshd_config && sed -i 's/^ClientAliveInterval.*/ClientAliveInterval 300/' /etc/ssh/sshd_config || echo 'ClientAliveInterval 300' >> /etc/ssh/sshd_config); (grep -q '^ClientAliveCountMax' /etc/ssh/sshd_config && sed -i 's/^ClientAliveCountMax.*/ClientAliveCountMax 2/' /etc/ssh/sshd_config || echo 'ClientAliveCountMax 2' >> /etc/ssh/sshd_config); (sshd -t && systemctl reload sshd || true); echo DONE`
		},
	},
	"S07": {
		Title:  "收紧口令最大有效期",
		Impact: "修改 login.defs 中 PASS_MAX_DAYS 为 90 天。影响新建用户及后续改密周期，已有用户需配合 chage 生效；可能导致长期不修改密码的账号过期。",
		Build: func(string) string {
			return `sed -i 's/^PASS_MAX_DAYS.*/PASS_MAX_DAYS 90/' /etc/login.defs && echo DONE`
		},
	},
	"S08": {
		Title:  "启用主机防火墙",
		Impact: "启用 firewalld/ufw 默认可能阻断未放行的业务端口。请先确认业务端口并预先放行，否则可能导致业务不可访问。",
		Build: func(string) string {
			return `systemctl enable --now firewalld && echo DONE || (systemctl enable --now ufw && echo DONE)`
		},
	},
	"S09": {
		Title:  "启用审计与系统日志服务",
		Impact: "启用 auditd/systemd-journald 会增加磁盘 I/O 和日志量，请确保 /var/log 空间充足。",
		Build: func(string) string {
			return `systemctl enable --now auditd systemd-journald 2>/dev/null; echo DONE`
		},
	},
	"S11": {
		Title:  "停用高危遗留服务",
		Impact: "停用 telnet/rsh/tftp 等不安全服务。若存在依赖这些协议的遗留业务/设备，将中断连接，请确认后再操作。",
		Build: func(detail string) string {
			svcs := parseDangerServices(detail)
			var cmds []string
			for _, s := range svcs {
				name := strings.TrimSuffix(strings.TrimSpace(s), ".service")
				if name == "" {
					continue
				}
				cmds = append(cmds, "systemctl disable --now "+name)
			}
			if len(cmds) == 0 {
				return ""
			}
			return strings.Join(cmds, " && ") + "; echo DONE"
		},
	},
}

func parseSystemAcctUsers(detail string) []string {
	idx := strings.Index(detail, ": ")
	if idx < 0 {
		return nil
	}
	rest := detail[idx+2:]
	parts := strings.Split(rest, ",")
	var users []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if u, _, ok := strings.Cut(p, ":"); ok && u != "" {
			users = append(users, u)
		}
	}
	return users
}

func parseDangerServices(detail string) []string {
	idx := strings.Index(detail, ": ")
	if idx < 0 {
		return nil
	}
	rest := detail[idx+2:]
	parts := strings.Split(rest, ",")
	var svcs []string
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			svcs = append(svcs, p)
		}
	}
	return svcs
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// wrapForSudo 解决 Ubuntu 普通用户执行 sed -i /etc/... 临时文件 Permission denied 问题
func wrapForSudo(cmd string) string {
	quoted := shellQuote(cmd)
	return fmt.Sprintf(`if [ "$(id -u)" -eq 0 ]; then
  sh -c %s
elif sudo -n true 2>/dev/null; then
  sudo -n sh -c %s
else
  echo "SUDO_PASSWORD_REQUIRED" >&2
  echo "当前用户 $(id -un) 不是 root，且未配置免密 sudo。" >&2
  echo "请选择：" >&2
  echo "  1) 使用 root 账号巡检；" >&2
  echo "  2) 为该用户配置 NOPASSWD sudo（visudo）；" >&2
  echo "  3) 手动登录主机执行建议命令。" >&2
  exit 126
fi`, quoted, quoted)
}

// ---------------------- 任务执行与定时调度 ----------------------

type RunManager struct {
	mu      sync.Mutex
	running bool
	done    int
	total   int
	lastErr string
}

type Server struct {
	store         *SQLStore
	runner        *RunManager
	defWorkers    int
	defTimeout    int
	webview2Info  WebView2Info
	onRunFinished func(rec RunRecord)
}

func (srv *Server) triggerInspection(hostIDs []string, categories []string, taskType, trigger string) (int, error) {
	if taskType == "" {
		taskType = "daily"
	}
	allHosts, err := srv.store.ListHosts()
	if err != nil {
		return 0, err
	}
	hostMap := make(map[string]Host, len(allHosts))
	for _, h := range allHosts {
		hostMap[h.ID] = h
	}
	var targets []Host
	if len(hostIDs) > 0 {
		for _, id := range hostIDs {
			if h, ok := hostMap[id]; ok {
				targets = append(targets, h)
			}
		}
	} else {
		targets = allHosts
	}
	if len(targets) == 0 {
		return 0, errors.New("暂无可巡检主机，请先在「主机管理」中添加主机")
	}

	srv.runner.mu.Lock()
	if srv.runner.running {
		srv.runner.mu.Unlock()
		return 0, errors.New("已有巡检任务正在执行中")
	}
	srv.runner.running = true
	srv.runner.done = 0
	srv.runner.total = len(targets)
	srv.runner.lastErr = ""
	srv.runner.mu.Unlock()

	th := srv.store.GetThresholds()
	sysCfg := srv.store.GetSysConfig(srv.defWorkers, srv.defTimeout)
	catSet := make(map[string]bool)
	for _, c := range categories {
		if c != "" {
			catSet[c] = true
		}
	}

	startAll := time.Now()
	go func() {
		sem := make(chan struct{}, sysCfg.Workers)
		var wg sync.WaitGroup
		var resMu sync.Mutex
		results := make([]HostResult, 0, len(targets))
		nowStr := time.Now().Format("2006-01-02 15:04:05")

		for _, h := range targets {
			wg.Add(1)
			go func(target Host) {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()

				res := inspectHost(target, hostMap, th, time.Duration(sysCfg.TimeoutSec)*time.Second, taskType, catSet)
				srv.store.UpdateHostLastCheck(target.ID, nowStr, res.Fingerprint)

				resMu.Lock()
				results = append(results, res)
				resMu.Unlock()

				srv.runner.mu.Lock()
				srv.runner.done++
				srv.runner.mu.Unlock()
			}(h)
		}
		wg.Wait()

		sort.Slice(results, func(i, j int) bool {
			if results[i].Group != results[j].Group {
				return results[i].Group < results[j].Group
			}
			if results[i].Name != results[j].Name {
				return results[i].Name < results[j].Name
			}
			return results[i].IP < results[j].IP
		})

		online, critTotal, warnTotal, okTotal, scoreSum := 0, 0, 0, 0, 0
		for _, r := range results {
			if r.Reachable {
				online++
				critTotal += r.CritCnt
				warnTotal += r.WarnCnt
				okTotal += r.OkCnt
				scoreSum += r.Score
			}
		}
		avgScore := 0.0
		if online > 0 {
			avgScore = round1(float64(scoreSum) / float64(online))
		}

		rec := RunRecord{
			ID:         newID("R"),
			Time:       nowStr,
			Trigger:    trigger,
			TaskType:   taskType,
			Categories: categories,
			Total:      len(results),
			Online:     online,
			Offline:    len(results) - online,
			CritTotal:  critTotal,
			WarnTotal:  warnTotal,
			OkTotal:    okTotal,
			AvgScore:   avgScore,
			DurationMS: time.Since(startAll).Milliseconds(),
			Results:    results,
		}
		err := srv.store.InsertRun(rec, sysCfg.KeepHistory)

		srv.runner.mu.Lock()
		srv.runner.running = false
		if err != nil {
			srv.runner.lastErr = err.Error()
		}
		srv.runner.mu.Unlock()

		if err == nil && srv.onRunFinished != nil {
			srv.onRunFinished(rec)
		}
	}()

	return len(targets), nil
}

func calcNextRun(t ScheduleTask, from time.Time) string {
	if !t.Enabled {
		return ""
	}
	if t.Mode == "daily" && len(t.DailyAt) == 5 && t.DailyAt[2] == ':' {
		hh, err1 := strconv.Atoi(t.DailyAt[:2])
		mm, err2 := strconv.Atoi(t.DailyAt[3:])
		if err1 == nil && err2 == nil {
			cand := time.Date(from.Year(), from.Month(), from.Day(), hh, mm, 0, 0, from.Location())
			if !cand.After(from) {
				cand = cand.Add(24 * time.Hour)
			}
			return cand.Format("2006-01-02 15:04:05")
		}
	}
	iv := t.IntervalMin
	if iv < 5 {
		iv = 60
	}
	return from.Add(time.Duration(iv) * time.Minute).Format("2006-01-02 15:04:05")
}

func (srv *Server) startScheduler() {
	ticker := time.NewTicker(15 * time.Second)
	go func() {
		for now := range ticker.C {
			tasks, err := srv.store.ListSchedules()
			if err != nil {
				continue
			}
			nowStr := now.Format("2006-01-02 15:04:05")
			for _, t := range tasks {
				if !t.Enabled {
					continue
				}
				if t.NextRun == "" {
					srv.store.UpdateScheduleRuntime(t.ID, t.LastRun, calcNextRun(t, now), t.LastStatus)
					continue
				}
				if nowStr >= t.NextRun {
					taskType := t.TaskType
					if taskType == "" {
						taskType = "daily"
					}
					_, err := srv.triggerInspection(t.HostIDs, t.Categories, taskType, "定时:"+t.Name)
					status := "已触发"
					if err != nil {
						status = "跳过:" + err.Error()
					}
					srv.store.UpdateScheduleRuntime(t.ID, nowStr, calcNextRun(t, now), status)
				}
			}
		}
	}()
}

// ---------------------- 报告生成（日常详细报告 + 等保三级合规报告） ----------------------

func buildReportHTML(run RunRecord, prof ReportProfile, mode string) string {
	isDaily := run.TaskType != "compliance"
	if mode == "daily" {
		isDaily = true
	} else if mode == "compliance" {
		isDaily = false
	}

	title := prof.Title
	if title == "" {
		if isDaily {
			title = "Linux 日常巡检详细报告"
		} else {
			title = "等保三级合规检测报告"
		}
	} else {
		if isDaily {
			title += " · 日常巡检详细报告"
		} else {
			title += " · 等保三级合规报告"
		}
	}

	var b strings.Builder
	b.WriteString("<!DOCTYPE html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>")
	b.WriteString(html.EscapeString(title))
	b.WriteString(`</title><style>
body{font-family:-apple-system,"Microsoft YaHei",sans-serif;margin:24px;color:#0f172a;font-size:13px;line-height:1.6}
h1{font-size:21px;margin:0 0 8px}
h2{font-size:16px;border-left:4px solid #1d6fa5;padding-left:8px;margin-top:22px}
h3{font-size:14px;margin:16px 0 6px}
table{width:100%;border-collapse:collapse;margin-top:8px;page-break-inside:auto}
th,td{padding:7px 9px;border:1px solid #dbe4ee;text-align:left;vertical-align:top}
th{background:#f1f6fb;font-weight:600}
.badge{display:inline-block;padding:1px 7px;border-radius:99px;font-size:11px;font-weight:600}
.b-OK{background:#dcfce7;color:#15803d}.b-WARN{background:#fef3c7;color:#b45309}.b-CRIT,.b-FAIL{background:#fee2e2;color:#b91c1c}
code{background:#f1f5f9;padding:1px 4px;border-radius:3px;font-family:Consolas,monospace;font-size:11px;word-break:break-all}
.meta{color:#64748b;font-size:12px;margin:6px 0 14px}
.kpi{display:flex;gap:12px;flex-wrap:wrap;margin:12px 0}
.kpi div{border:1px solid #dbe4ee;border-radius:6px;padding:8px 12px;background:#f8fafc;min-width:120px}
.kpi b{display:block;font-size:18px;color:#1d6fa5}
pre{background:#f8fafc;border:1px solid #e2e8f0;padding:8px;border-radius:4px;white-space:pre-wrap;font-family:Consolas,monospace;font-size:11.5px}
</style></head><body>`)
	b.WriteString("<h1>" + html.EscapeString(title) + "</h1>")
	b.WriteString("<div class=\"meta\">")
	if prof.Org != "" {
		b.WriteString("单位/部门：" + html.EscapeString(prof.Org) + " &nbsp; ")
	}
	if prof.Inspector != "" {
		b.WriteString("巡检人：" + html.EscapeString(prof.Inspector) + " &nbsp; ")
	}
	b.WriteString("批次：" + html.EscapeString(run.ID) + " &nbsp; 时间：" + html.EscapeString(run.Time) + " &nbsp; 触发：" + html.EscapeString(run.Trigger) + " &nbsp; ")
	b.WriteString(fmt.Sprintf("主机 %d / 在线 %d / 失败 %d &nbsp; 严重 %d / 警告 %d / 正常 %d &nbsp; 平均分 %.1f &nbsp; 耗时 %dms",
		run.Total, run.Online, run.Offline, run.CritTotal, run.WarnTotal, run.OkTotal, run.AvgScore, run.DurationMS))
	b.WriteString("</div>")

	if isDaily {
		// 日常巡检：详细报告
		b.WriteString("<div class=\"kpi\">")
		b.WriteString(fmt.Sprintf("<div>巡检健康度<b>%.1f / 100</b></div>", run.AvgScore))
		b.WriteString(fmt.Sprintf("<div>在线主机<b>%d / %d</b></div>", run.Online, run.Total))
		b.WriteString(fmt.Sprintf("<div>异常项<b style=\"color:#b91c1c\">%d</b></div>", run.CritTotal+run.WarnTotal))
		b.WriteString(fmt.Sprintf("<div>正常采集项<b style=\"color:#15803d\">%d</b></div>", run.OkTotal))
		b.WriteString("</div>")

		b.WriteString("<h2>一、主机巡检汇总</h2>")
		b.WriteString("<table><thead><tr><th>分组</th><th>主机</th><th>IP:端口</th><th>系统</th><th>状态</th><th>健康分</th><th>CPU%</th><th>IOWait%</th><th>内存%</th><th>Swap%</th><th>磁盘最高%</th><th>Inode最高%</th><th>负载</th><th>严重/警告</th></tr></thead><tbody>")
		for _, r := range run.Results {
			if !r.Reachable {
				b.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s:%d</td><td>-</td><td><span class=\"badge b-FAIL\">FAIL</span></td><td>0</td><td colspan=\"8\">%s</td></tr>",
					html.EscapeString(r.Group), html.EscapeString(r.Name), html.EscapeString(r.IP), r.Port, html.EscapeString(r.Error)))
				continue
			}
			b.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s:%d</td><td>%s</td><td><span class=\"badge b-%s\">%s</span></td><td>%d</td><td>%.1f%%</td><td>%.1f%%</td><td>%.1f%%</td><td>%.1f%%</td><td>%d%%</td><td>%d%%</td><td>%s</td><td>%d / %d</td></tr>",
				html.EscapeString(r.Group), html.EscapeString(r.Name), html.EscapeString(r.IP), r.Port,
				html.EscapeString(r.Sys.OS), r.Status, r.Status, r.Score,
				r.Metrics.CPUPct, r.Metrics.IOWaitPct, r.Metrics.MemPct, r.Metrics.SwapPct,
				r.Metrics.DiskMaxPct, r.Metrics.InodeMaxPct, html.EscapeString(r.Metrics.Load), r.CritCnt, r.WarnCnt))
		}
		b.WriteString("</tbody></table>")

		b.WriteString("<h2>二、单机详细巡检档案</h2>")
		for _, r := range run.Results {
			if !r.Reachable {
				continue
			}
			b.WriteString(fmt.Sprintf("<h3>%s（%s:%d）— 健康分 %d</h3>", html.EscapeString(r.Name), html.EscapeString(r.IP), r.Port, r.Score))
			b.WriteString("<table><tbody>")
			b.WriteString(fmt.Sprintf("<tr><th style=\"width:140px\">主机名</th><td>%s</td><th style=\"width:140px\">操作系统</th><td>%s</td></tr>", html.EscapeString(r.Sys.Hostname), html.EscapeString(r.Sys.OS)))
			b.WriteString(fmt.Sprintf("<tr><th>内核/架构</th><td>%s / %s</td><th>运行时长</th><td>%s</td></tr>", html.EscapeString(r.Sys.Kernel), html.EscapeString(r.Sys.Arch), html.EscapeString(r.Sys.Uptime)))
			b.WriteString(fmt.Sprintf("<tr><th>CPU 型号/核数</th><td>%s / %d核</td><th>进程数 / Cron</th><td>%d / %d</td></tr>", html.EscapeString(r.Sys.CPUModel), r.Sys.CPUCores, r.Sys.Procs, r.Sys.CronJobs))
			b.WriteString(fmt.Sprintf("<tr><th>内存总量</th><td>%d MB</td><th>负载 (1/5/15)</th><td>%s</td></tr>", r.Metrics.MemTotalMB, html.EscapeString(r.Metrics.Load)))
			b.WriteString(fmt.Sprintf("<tr><th>SSH 指纹</th><td colspan=\"3\"><code>%s</code></td></tr>", html.EscapeString(r.Fingerprint)))
			b.WriteString("</tbody></table>")

			if len(r.Disks) > 0 {
				b.WriteString("<table><thead><tr><th>文件系统</th><th>容量</th><th>已用</th><th>可用</th><th>使用率</th><th>挂载点</th></tr></thead><tbody>")
				for _, d := range r.Disks {
					b.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%d%%</td><td>%s</td></tr>",
						html.EscapeString(d.FS), html.EscapeString(d.Size), html.EscapeString(d.Used), html.EscapeString(d.Avail), d.Pct, html.EscapeString(d.Mount)))
				}
				b.WriteString("</tbody></table>")
			}

			if r.Details != nil {
				b.WriteString("<table><tbody>")
				if vp, ok := r.Details["top_procs"].([]any); ok && len(vp) > 0 {
					b.WriteString("<tr><th style=\"width:140px\">TOP 进程</th><td><pre>")
					for _, p := range vp {
						b.WriteString(html.EscapeString(fmt.Sprint(p)) + "\n")
					}
					b.WriteString("</pre></td></tr>")
				}
				if lp, ok := r.Details["listen_ports"].([]any); ok && len(lp) > 0 {
					b.WriteString("<tr><th>监听端口</th><td><code>" + html.EscapeString(strings.Join(toStringSlice(lp), " | ")) + "</code></td></tr>")
				}
				if cs, ok := r.Details["conn_stat"].([]any); ok && len(cs) > 0 {
					b.WriteString("<tr><th>连接状态统计</th><td><code>" + html.EscapeString(strings.Join(toStringSlice(cs), " | ")) + "</code></td></tr>")
				}
				if oe, ok := r.Details["oom_events"].([]any); ok && len(oe) > 0 {
					b.WriteString("<tr><th>OOM 事件</th><td><pre>" + html.EscapeString(strings.Join(toStringSlice(oe), "\n")) + "</pre></td></tr>")
				}
				if lu, ok := r.Details["logged_users"].([]any); ok {
					b.WriteString("<tr><th>当前登录用户</th><td>" + html.EscapeString(strings.Join(toStringSlice(lu), ", ")) + "</td></tr>")
				}
				if fl, ok := r.Details["failed_logins"]; ok {
					b.WriteString(fmt.Sprintf("<tr><th>最近失败登录</th><td>%v 条</td></tr>", fl))
				}
				if vls, ok := r.Details["var_log_size"]; ok {
					b.WriteString(fmt.Sprintf("<tr><th>/var/log 大小</th><td>%v</td></tr>", vls))
				}
				if ntp, ok := r.Details["ntp_sync"]; ok {
					b.WriteString(fmt.Sprintf("<tr><th>NTP 同步</th><td>%v</td></tr>", ntp))
				}
				if ul, ok := r.Details["ulimit_n"]; ok {
					b.WriteString(fmt.Sprintf("<tr><th>ulimit -n / file-nr</th><td>%v / %v</td></tr>", ul, r.Details["file_nr"]))
				}
				b.WriteString("</tbody></table>")
			}

			b.WriteString("<table><thead><tr><th>编号</th><th>分类</th><th>检查项</th><th>级别</th><th>详细结果</th><th>建议</th></tr></thead><tbody>")
			for _, c := range r.Checks {
				b.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s</td><td><span class=\"badge b-%s\">%s</span></td><td>%s</td><td>%s</td></tr>",
					html.EscapeString(c.ID), html.EscapeString(c.Cat), html.EscapeString(c.Title),
					c.Level, c.Level, strings.ReplaceAll(html.EscapeString(c.Detail), "\n", "<br>"),
					func() string {
						if c.Advice == "" {
							return "-"
						}
						return "<code>" + html.EscapeString(c.Advice) + "</code>"
					}()))
			}
			b.WriteString("</tbody></table>")
		}
	} else {
		// 等保三级合规报告
		b.WriteString("<div class=\"kpi\">")
		b.WriteString(fmt.Sprintf("<div>等保三级合规得分<b>%.1f / 100</b></div>", run.AvgScore))
		b.WriteString(fmt.Sprintf("<div>在线主机<b>%d / %d</b></div>", run.Online, run.Total))
		b.WriteString(fmt.Sprintf("<div>严重不合规<b style=\"color:#b91c1c\">%d</b></div>", run.CritTotal))
		b.WriteString(fmt.Sprintf("<div>警告不合规<b style=\"color:#b45309\">%d</b></div>", run.WarnTotal))
		b.WriteString(fmt.Sprintf("<div>合规项<b style=\"color:#15803d\">%d</b></div>", run.OkTotal))
		b.WriteString("</div>")

		b.WriteString("<h2>一、等保三级控制域合规汇总</h2>")
		domains := []string{"身份鉴别", "访问控制", "安全审计", "入侵防范", "集中管控"}
		b.WriteString("<table><thead><tr><th>主机</th><th>状态</th><th>健康分</th>")
		for _, d := range domains {
			b.WriteString("<th>" + d + "</th>")
		}
		b.WriteString("<th>严重/警告</th></tr></thead><tbody>")
		for _, r := range run.Results {
			if !r.Reachable {
				b.WriteString(fmt.Sprintf("<tr><td>%s (%s)</td><td><span class=\"badge b-FAIL\">FAIL</span></td><td>0</td><td colspan=\"%d\">%s</td><td>-</td></tr>",
					html.EscapeString(r.Name), html.EscapeString(r.IP), len(domains), html.EscapeString(r.Error)))
				continue
			}
			b.WriteString(fmt.Sprintf("<tr><td>%s (%s:%d)</td><td><span class=\"badge b-%s\">%s</span></td><td>%d</td>",
				html.EscapeString(r.Name), html.EscapeString(r.IP), r.Port, r.Status, r.Status, r.Score))
			for _, d := range domains {
				okCnt, badCnt := 0, 0
				for _, c := range r.Checks {
					if c.Domain == d {
						if c.Level == "OK" {
							okCnt++
						} else {
							badCnt++
						}
					}
				}
				if badCnt == 0 && okCnt > 0 {
					b.WriteString(fmt.Sprintf("<td style=\"color:#15803d\">合规(%d)</td>", okCnt))
				} else if badCnt > 0 {
					b.WriteString(fmt.Sprintf("<td style=\"color:#b91c1c\">不合规(%d)</td>", badCnt))
				} else {
					b.WriteString("<td>-</td>")
				}
			}
			b.WriteString(fmt.Sprintf("<td>%d / %d</td></tr>", r.CritCnt, r.WarnCnt))
		}
		b.WriteString("</tbody></table>")

		b.WriteString("<h2>二、等保三级逐项核查明细</h2>")
		for _, r := range run.Results {
			if !r.Reachable {
				continue
			}
			b.WriteString(fmt.Sprintf("<h3>%s（%s:%d）— 合规分 %d</h3>", html.EscapeString(r.Name), html.EscapeString(r.IP), r.Port, r.Score))
			b.WriteString("<table><thead><tr><th>编号</th><th>控制域</th><th>检查项</th><th>合规状态</th><th>当前核查结果</th><th>整改建议命令</th></tr></thead><tbody>")
			for _, c := range r.Checks {
				b.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s</td><td><span class=\"badge b-%s\">%s</span></td><td>%s</td><td>%s</td></tr>",
					html.EscapeString(c.ID), html.EscapeString(c.Domain), html.EscapeString(c.Title),
					c.Level, c.Level, strings.ReplaceAll(html.EscapeString(c.Detail), "\n", "<br>"),
					func() string {
						if c.Advice == "" {
							return "-"
						}
						return "<code>" + html.EscapeString(c.Advice) + "</code>"
					}()))
			}
			b.WriteString("</tbody></table>")
		}
	}

	b.WriteString("<div class=\"meta\" style=\"margin-top:24px\">由数普智能巡检服务（SUPOOL）生成 · 等保三级合规/日常分离版</div>")
	b.WriteString("</body></html>")
	return b.String()
}

func toStringSlice(vals []any) []string {
	out := make([]string, 0, len(vals))
	for _, v := range vals {
		out = append(out, fmt.Sprint(v))
	}
	return out
}

// ---------------------- HTTP 接口 ----------------------

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (srv *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	data, err := webAssets.ReadFile("frontend/dist/index.html")
	if err != nil {
		http.Error(w, "前端资源加载失败", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write(data)
}

func (srv *Server) handleState(w http.ResponseWriter, r *http.Request) {
	hosts, _ := srv.store.ListHosts()
	safeHosts := make([]SafeHost, 0, len(hosts))
	for _, h := range hosts {
		safeHosts = append(safeHosts, toSafeHost(h))
	}

	runs, _ := srv.store.ListRuns(60)
	baseID := srv.store.GetBaselineRunID()

	var latestDaily, latestCompliance *RunRecord
	var dailyRuns, compRuns []RunRecord
	for i := range runs {
		if runs[i].TaskType == "compliance" {
			compRuns = append(compRuns, runs[i])
			if latestCompliance == nil {
				c := runs[i]
				latestCompliance = &c
			}
		} else {
			dailyRuns = append(dailyRuns, runs[i])
			if latestDaily == nil {
				c := runs[i]
				latestDaily = &c
			}
		}
	}

	var latest *RunRecord
	if latestDaily != nil {
		latest = latestDaily
	} else if len(runs) > 0 {
		latest = &runs[0]
	}

	var base *RunRecord
	if baseID != "" {
		for i := range runs {
			if runs[i].ID == baseID {
				c := runs[i]
				base = &c
				break
			}
		}
	}
	diff := DiffResult{Worse: []string{}, Better: []string{}}
	if latest != nil && base != nil {
		diff = compareBaseline(*latest, base)
	}

	type runBrief struct {
		ID         string   `json:"id"`
		Time       string   `json:"time"`
		Trigger    string   `json:"trigger"`
		TaskType   string   `json:"task_type"`
		Categories []string `json:"categories"`
		Total      int      `json:"total"`
		Online     int      `json:"online"`
		Offline    int      `json:"offline"`
		CritTotal  int      `json:"crit_total"`
		WarnTotal  int      `json:"warn_total"`
		OkTotal    int      `json:"ok_total"`
		AvgScore   float64  `json:"avg_score"`
		DurationMS int64    `json:"duration_ms"`
	}
	briefs := make([]runBrief, 0, len(runs))
	for _, rec := range runs {
		briefs = append(briefs, runBrief{
			ID: rec.ID, Time: rec.Time, Trigger: rec.Trigger, TaskType: rec.TaskType, Categories: rec.Categories,
			Total: rec.Total, Online: rec.Online, Offline: rec.Offline,
			CritTotal: rec.CritTotal, WarnTotal: rec.WarnTotal, OkTotal: rec.OkTotal, AvgScore: rec.AvgScore, DurationMS: rec.DurationMS,
		})
	}

	dayCounts := map[string]int{}
	for _, rec := range runs {
		if len(rec.Time) >= 10 {
			dayCounts[rec.Time[:10]]++
		}
	}
	type dayCov struct {
		Date  string `json:"date"`
		Count int    `json:"count"`
	}
	last7 := []dayCov{}
	now := time.Now()
	for i := 6; i >= 0; i-- {
		d := now.AddDate(0, 0, -i).Format("2006-01-02")
		last7 = append(last7, dayCov{Date: d, Count: dayCounts[d]})
	}

	schedules, _ := srv.store.ListSchedules()
	tickets, _ := srv.store.ListTickets()
	aiReviews, _ := srv.store.ListAIReviews(20)

	srv.runner.mu.Lock()
	runStatus := map[string]any{
		"running": srv.runner.running,
		"done":    srv.runner.done,
		"total":   srv.runner.total,
		"error":   srv.runner.lastErr,
	}
	srv.runner.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"hosts":             safeHosts,
		"thresholds":        srv.store.GetThresholds(),
		"profile":           srv.store.GetProfile(),
		"sys_config":        srv.store.GetSysConfig(srv.defWorkers, srv.defTimeout),
		"ai_config":         srv.store.GetSafeAIConfig(),
		"ai_reviews":        aiReviews,
		"autostart":         getAutoStartStatus(),
		"webview2":          srv.webview2Info,
		"baseline_run_id":   baseID,
		"latest_run":        latest,
		"latest_daily":      latestDaily,
		"latest_compliance": latestCompliance,
		"diff":              diff,
		"history":           briefs,
		"last7":             last7,
		"schedules":         schedules,
		"tickets":           tickets,
		"run_status":        runStatus,
		"storage_info": map[string]string{
			"engine":     "SQLite (WAL)",
			"db_path":    srv.store.dbPath,
			"cipher":     "AES-256-GCM",
			"key_source": srv.store.crypto.keySrc,
		},
	})
}

func (srv *Server) handleTrend(w http.ResponseWriter, r *http.Request) {
	hostKey := r.URL.Query().Get("host_key")
	runs, _ := srv.store.ListRuns(30)
	type point struct {
		Time   string  `json:"time"`
		CPU    float64 `json:"cpu"`
		Mem    float64 `json:"mem"`
		Disk   int     `json:"disk"`
		Load1m float64 `json:"load_1m"`
		Score  int     `json:"score"`
	}
	pts := []point{}
	for i := len(runs) - 1; i >= 0; i-- {
		for _, hr := range runs[i].Results {
			if hr.Key == hostKey && hr.Reachable {
				pts = append(pts, point{
					Time: runs[i].Time, CPU: hr.Metrics.CPUPct, Mem: hr.Metrics.MemPct,
					Disk: hr.Metrics.DiskMaxPct, Load1m: hr.Metrics.Load1m, Score: hr.Score,
				})
				break
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"points": pts})
}

func (srv *Server) handleHosts(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var req Host
		if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
			return
		}
		req.IP = strings.TrimSpace(req.IP)
		req.Name = strings.TrimSpace(req.Name)
		req.Group = strings.TrimSpace(req.Group)
		req.User = strings.TrimSpace(req.User)
		if req.IP == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "IP 地址或域名不能为空"})
			return
		}
		if req.Name == "" {
			req.Name = req.IP
		}
		if req.Group == "" {
			req.Group = "默认分组"
		}
		if req.Port <= 0 || req.Port > 65535 {
			req.Port = 22
		}
		if req.User == "" {
			req.User = "sysadmin"
		}
		if req.AuthType == "" {
			req.AuthType = "key_file"
		}
		saved, err := srv.store.SaveHost(req)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "host": toSafeHost(saved)})

	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if err := srv.store.DeleteHost(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
	}
}

func (srv *Server) handleHostTest(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req Host
	if err := json.NewDecoder(io.LimitReader(r.Body, 2<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	all, _ := srv.store.ListHosts()
	hostMap := make(map[string]Host, len(all))
	for _, h := range all {
		hostMap[h.ID] = h
	}
	if req.ID != "" {
		if old, ok := hostMap[req.ID]; ok {
			if req.IP == "" {
				req = old
			} else {
				if req.Secret == "" && old.AuthType == req.AuthType {
					req.Secret = old.Secret
				}
				if req.Passphrase == "" && old.AuthType == req.AuthType {
					req.Passphrase = old.Passphrase
				}
			}
		}
	}
	if strings.TrimSpace(req.IP) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请先填写主机 IP"})
		return
	}
	sysCfg := srv.store.GetSysConfig(srv.defWorkers, srv.defTimeout)
	timeout := time.Duration(sysCfg.TimeoutSec) * time.Second

	start := time.Now()
	wrap, err := dialSSH(req, hostMap, timeout)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	defer wrap.Close()

	out, stderr, err := runRemoteScript(wrap.target, `echo "$(hostname) | $( (. /etc/os-release 2>/dev/null && printf '%s' "$PRETTY_NAME") || uname -sr )"`, timeout)
	if err != nil && strings.TrimSpace(out) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": strings.TrimSpace(stderr) + " " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "latency_ms": time.Since(start).Milliseconds(),
		"fingerprint": wrap.fingerprint, "info": strings.TrimSpace(out),
	})
}

func (srv *Server) handleImportCSV(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		CSV string `json:"csv"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	reader := csv.NewReader(strings.NewReader(strings.TrimPrefix(req.CSV, "\ufeff")))
	reader.FieldsPerRecord = -1
	header, err := reader.Read()
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "CSV 解析失败"})
		return
	}
	colIdx := map[string]int{}
	for i, c := range header {
		colIdx[strings.ToLower(strings.TrimSpace(c))] = i
	}
	getCol := func(row []string, name string) string {
		if idx, ok := colIdx[name]; ok && idx < len(row) {
			return strings.TrimSpace(row[idx])
		}
		return ""
	}
	existingHosts, _ := srv.store.ListHosts()
	existing := map[string]bool{}
	for _, h := range existingHosts {
		existing[fmt.Sprintf("%s:%d", h.IP, h.Port)] = true
	}
	added, skipped := 0, 0
	for {
		row, err := reader.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || len(row) == 0 {
			continue
		}
		ip := getCol(row, "ip")
		if ip == "" || strings.HasPrefix(ip, "#") {
			continue
		}
		port := parseInt(getCol(row, "port"), 22)
		if port <= 0 || port > 65535 {
			port = 22
		}
		key := fmt.Sprintf("%s:%d", ip, port)
		if existing[key] {
			skipped++
			continue
		}
		authType := strings.ToLower(getCol(row, "auth_type"))
		if authType == "" || authType == "key" {
			authType = "key_file"
		}
		name := getCol(row, "name")
		if name == "" {
			name = ip
		}
		group := getCol(row, "group")
		if group == "" {
			group = "默认分组"
		}
		user := getCol(row, "user")
		if user == "" {
			user = "sysadmin"
		}
		h := Host{
			Group:      group,
			Name:       name,
			IP:         ip,
			Port:       port,
			User:       user,
			AuthType:   authType,
			Secret:     getCol(row, "secret"),
			Passphrase: getCol(row, "passphrase"),
			Note:       getCol(row, "note"),
		}
		if _, err := srv.store.SaveHost(h); err != nil {
			skipped++
			continue
		}
		existing[key] = true
		added++
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "added": added, "skipped": skipped})
}

func (srv *Server) handleRun(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		HostIDs    []string `json:"host_ids"`
		Categories []string `json:"categories"`
		TaskType   string   `json:"task_type"` // daily | compliance
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	if req.TaskType == "" {
		req.TaskType = "daily"
	}
	trigger := "日常手动"
	if req.TaskType == "compliance" {
		trigger = "合规手动"
	}
	count, err := srv.triggerInspection(req.HostIDs, req.Categories, req.TaskType, trigger)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": count})
}

func (srv *Server) handleRunDetail(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "缺少 id 参数"})
		return
	}
	run, err := srv.store.GetRun(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "未找到该批次"})
		return
	}
	baseID := srv.store.GetBaselineRunID()
	diff := DiffResult{Worse: []string{}, Better: []string{}}
	if baseID != "" && baseID != id {
		if base, err := srv.store.GetRun(baseID); err == nil {
			diff = compareBaseline(run, &base)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"run": run, "diff": diff})
}

func (srv *Server) handleRunDelete(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	if id == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "缺少 id"})
		return
	}
	if err := srv.store.DeleteRun(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) handleBaseline(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		RunID string `json:"run_id"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	if strings.TrimSpace(req.RunID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "run_id 必填"})
		return
	}
	srv.store.SetSetting("baseline_run_id", req.RunID)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) handleReportExport(w http.ResponseWriter, r *http.Request) {
	runID := r.URL.Query().Get("run_id")
	mode := r.URL.Query().Get("mode")
	var run RunRecord
	if runID != "" {
		rec, err := srv.store.GetRun(runID)
		if err != nil {
			http.Error(w, "未找到该批次", http.StatusNotFound)
			return
		}
		run = rec
	} else {
		runs, _ := srv.store.ListRuns(1)
		if len(runs) == 0 {
			http.Error(w, "暂无巡检数据", http.StatusNotFound)
			return
		}
		run = runs[0]
	}
	if mode == "" {
		mode = run.TaskType
	}
	if mode == "" {
		mode = "daily"
	}
	htmlStr := buildReportHTML(run, srv.store.GetProfile(), mode)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="supool-report-%s.html"`, run.ID))
	_, _ = w.Write([]byte(htmlStr))
}

func (srv *Server) handleExportCSV(w http.ResponseWriter, r *http.Request) {
	runID := r.URL.Query().Get("run_id")
	if runID == "" {
		http.Error(w, "缺少 run_id", http.StatusBadRequest)
		return
	}
	run, err := srv.store.GetRun(runID)
	if err != nil {
		http.Error(w, "未找到批次", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="supool-%s.csv"`, run.ID))
	_, _ = w.Write([]byte("\ufeff"))
	writer := csv.NewWriter(w)
	_ = writer.Write([]string{"主机", "IP", "编号", "分类", "控制域", "检查项", "级别", "详情", "整改建议"})
	for _, hr := range run.Results {
		for _, c := range hr.Checks {
			_ = writer.Write([]string{hr.Name, hr.IP, c.ID, c.Cat, c.Domain, c.Title, c.Level, c.Detail, c.Advice})
		}
	}
	writer.Flush()
}

func (srv *Server) handleTickets(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req FixTicket
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	req.UpdatedAt = time.Now().Format("2006-01-02 15:04:05")
	if err := srv.store.SaveTicket(req); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) handleSchedules(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPost:
		var req ScheduleTask
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
			return
		}
		if req.ID == "" {
			req.NextRun = calcNextRun(req, time.Now())
		} else {
			// 编辑时若启用且未设置 next_run，则重算
			if req.Enabled && req.NextRun == "" {
				req.NextRun = calcNextRun(req, time.Now())
			}
		}
		if err := srv.store.SaveSchedule(req); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	case http.MethodDelete:
		id := r.URL.Query().Get("id")
		if err := srv.store.DeleteSchedule(id); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
	}
}

func (srv *Server) handleScheduleAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		ID     string `json:"id"`
		Action string `json:"action"` // toggle | run_now | pause_all
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	tasks, _ := srv.store.ListSchedules()
	if req.Action == "pause_all" {
		for _, t := range tasks {
			if t.Enabled {
				t.Enabled = false
				t.NextRun = ""
				_ = srv.store.SaveSchedule(t)
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	for _, t := range tasks {
		if t.ID != req.ID {
			continue
		}
		switch req.Action {
		case "toggle":
			t.Enabled = !t.Enabled
			if t.Enabled {
				t.NextRun = calcNextRun(t, time.Now())
			} else {
				t.NextRun = ""
			}
			_ = srv.store.SaveSchedule(t)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "enabled": t.Enabled})
			return
		case "run_now":
			taskType := t.TaskType
			if taskType == "" {
				taskType = "daily"
			}
			_, err := srv.triggerInspection(t.HostIDs, t.Categories, taskType, "定时立即:"+t.Name)
			if err != nil {
				writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
				return
			}
			nowStr := time.Now().Format("2006-01-02 15:04:05")
			srv.store.UpdateScheduleRuntime(t.ID, nowStr, calcNextRun(t, time.Now()), "立即触发")
			writeJSON(w, http.StatusOK, map[string]any{"ok": true})
			return
		}
	}
	writeJSON(w, http.StatusNotFound, map[string]string{"error": "任务不存在"})
}

func (srv *Server) handleSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		Thresholds json.RawMessage `json:"thresholds"`
		Profile    json.RawMessage `json:"profile"`
		SysConfig  json.RawMessage `json:"sys_config"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	if len(req.Thresholds) > 0 {
		srv.store.SetSetting("thresholds", string(req.Thresholds))
	}
	if len(req.Profile) > 0 {
		srv.store.SetSetting("profile", string(req.Profile))
	}
	if len(req.SysConfig) > 0 {
		srv.store.SetSetting("sys_config", string(req.SysConfig))
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (srv *Server) handleDBBackup(w http.ResponseWriter, r *http.Request) {
	_, _ = srv.store.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
	data, err := os.ReadFile(srv.store.dbPath)
	if err != nil {
		http.Error(w, "读取数据库失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="supool.db"`)
	_, _ = w.Write(data)
}

func (srv *Server) handleHardenApply(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		HostID  string `json:"host_id"`
		CheckID string `json:"check_id"`
		Confirm bool   `json:"confirm"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
		return
	}
	if !req.Confirm {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "必须确认影响提示后方可执行"})
		return
	}
	fix, ok := hardenFixes[req.CheckID]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "该项目不支持在线自动修复，请人工处理"})
		return
	}

	hosts, _ := srv.store.ListHosts()
	hostMap := make(map[string]Host, len(hosts))
	for _, h := range hosts {
		hostMap[h.ID] = h
	}
	h, ok := hostMap[req.HostID]
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "主机不存在"})
		return
	}

	detail := ""
	runs, _ := srv.store.ListRuns(10)
	for _, run := range runs {
		found := false
		for _, hr := range run.Results {
			if hr.HostID == req.HostID {
				for _, c := range hr.Checks {
					if c.ID == req.CheckID {
						detail = c.Detail
						found = true
						break
					}
				}
			}
			if found {
				break
			}
		}
		if found {
			break
		}
	}

	cmd := fix.Build(detail)
	if strings.TrimSpace(cmd) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "无法生成修复命令（缺少必要参数或需人工处理）"})
		return
	}

	wrapped := wrapForSudo(cmd)

	sysCfg := srv.store.GetSysConfig(srv.defWorkers, srv.defTimeout)
	timeout := time.Duration(sysCfg.TimeoutSec) * time.Second

	wrap, err := dialSSH(h, hostMap, timeout)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "SSH 连接失败: " + err.Error()})
		return
	}
	defer wrap.Close()

	out, stderr, err := runRemoteScript(wrap.target, wrapped, timeout+30*time.Second)

	combined := strings.TrimSpace(stderr) + "\n" + strings.TrimSpace(out)
	if strings.Contains(combined, "SUDO_PASSWORD_REQUIRED") {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        false,
			"need_sudo": true,
			"error":     "该主机当前登录用户不是 root，且未配置免密 sudo。请选择：① 使用 root 账号巡检；② 为该用户配置 NOPASSWD sudo（visudo 添加：`<user> ALL=(ALL) NOPASSWD: ALL`）；③ 手动登录主机执行建议命令。",
		})
		return
	}
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false, "error": "执行失败: " + strings.TrimSpace(stderr), "output": strings.TrimSpace(out),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true, "output": strings.TrimSpace(out), "impact": fix.Impact,
	})
}

// ---------------------- Wails v2 原生桌面应用与文件对话框 ----------------------

type WailsApp struct {
	ctx          context.Context
	srv          *Server
	store        *SQLStore
	tray         *winTray
	startHidden  bool
	quitting     atomic.Bool
	notifiedTray atomic.Bool
}

func (a *WailsApp) startup(ctx context.Context) {
	a.ctx = ctx
	a.tray = startSystemTray(a)
}

func (a *WailsApp) beforeClose(ctx context.Context) (prevent bool) {
	if a.quitting.Load() {
		return false
	}
	sysCfg := a.srv.store.GetSysConfig(a.srv.defWorkers, a.srv.defTimeout)
	if sysCfg.CloseToTrayEnabled() {
		wailsrt.WindowHide(ctx)
		if a.notifiedTray.CompareAndSwap(false, true) {
			a.showTrayNotification(
				"数普智能巡检服务 已最小化到系统托盘",
				"定时巡检任务仍在后台继续运行。单击托盘图标恢复界面，右键菜单可退出程序。",
			)
		}
		return true
	}
	return false
}

func (a *WailsApp) shutdown(ctx context.Context) {
	a.quitting.Store(true)
	if a.tray != nil {
		a.tray.Close()
	}
	if a.store != nil && a.store.db != nil {
		_, _ = a.store.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		_ = a.store.db.Close()
	}
}

func (a *WailsApp) showWindow() {
	if a.ctx == nil {
		return
	}
	wailsrt.WindowUnminimise(a.ctx)
	wailsrt.WindowShow(a.ctx)
}

func (a *WailsApp) hideToTray() {
	if a.ctx == nil {
		return
	}
	wailsrt.WindowHide(a.ctx)
}

func (a *WailsApp) showTrayNotification(title, body string) {
	if a.tray != nil {
		a.tray.Notify(title, body)
	}
}

func (a *WailsApp) triggerFromTray(taskType string) {
	trigger := "托盘日常"
	label := "日常巡检"
	if taskType == "compliance" {
		trigger = "托盘合规"
		label = "等保三级合规检测"
	}
	cnt, err := a.srv.triggerInspection(nil, nil, taskType, trigger)
	if err != nil {
		a.showTrayNotification("无法启动"+label, err.Error())
		return
	}
	a.showTrayNotification("已启动"+label, fmt.Sprintf("正在后台并发检测 %d 台主机，完成后将通知结果。", cnt))
}

func (a *WailsApp) toggleAutoStartFromTray() {
	st := getAutoStartStatus()
	if !st.Supported {
		return
	}
	nextEnabled := !st.Enabled
	if err := setAutoStart(nextEnabled, true); err != nil {
		a.showTrayNotification("开机自启动设置失败", err.Error())
		return
	}
	if nextEnabled {
		a.showTrayNotification("已开启开机自启动", "下次登录 Windows 时将以 --minimized 静默启动到系统托盘。")
	} else {
		a.showTrayNotification("已关闭开机自启动", "已从当前用户启动项（HKCU\\...\\Run）中移除数普智能巡检服务。")
	}
}

func (a *WailsApp) requestQuit() {
	a.quitting.Store(true)
	if a.tray != nil {
		a.tray.Close()
	}
	if a.ctx != nil {
		wailsrt.Quit(a.ctx)
	}
}

func buildRunCSVBytes(run RunRecord) []byte {
	var buf bytes.Buffer
	buf.WriteString("\ufeff")
	writer := csv.NewWriter(&buf)
	_ = writer.Write([]string{"主机", "IP", "编号", "分类", "控制域", "检查项", "级别", "详情", "整改建议"})
	for _, hr := range run.Results {
		for _, c := range hr.Checks {
			_ = writer.Write([]string{hr.Name, hr.IP, c.ID, c.Cat, c.Domain, c.Title, c.Level, c.Detail, c.Advice})
		}
	}
	writer.Flush()
	return buf.Bytes()
}

func newAppMux(app *WailsApp) *http.ServeMux {
	srv := app.srv
	mux := http.NewServeMux()
	mux.HandleFunc("/api/state", srv.handleState)
	mux.HandleFunc("/api/hosts", srv.handleHosts)
	mux.HandleFunc("/api/hosts/test", srv.handleHostTest)
	mux.HandleFunc("/api/hosts/import", srv.handleImportCSV)
	mux.HandleFunc("/api/run", srv.handleRun)
	mux.HandleFunc("/api/run/detail", srv.handleRunDetail)
	mux.HandleFunc("/api/run/delete", srv.handleRunDelete)
	mux.HandleFunc("/api/baseline", srv.handleBaseline)
	mux.HandleFunc("/api/report/export", srv.handleReportExport)
	mux.HandleFunc("/api/report/csv", srv.handleExportCSV)
	mux.HandleFunc("/api/trend", srv.handleTrend)
	mux.HandleFunc("/api/tickets", srv.handleTickets)
	mux.HandleFunc("/api/schedules", srv.handleSchedules)
	mux.HandleFunc("/api/schedules/action", srv.handleScheduleAction)
	mux.HandleFunc("/api/settings", srv.handleSettings)
	mux.HandleFunc("/api/db/backup", srv.handleDBBackup)
	mux.HandleFunc("/api/harden/apply", srv.handleHardenApply)
	mux.HandleFunc("/api/ai/config", srv.handleAIConfig)
	mux.HandleFunc("/api/ai/test", srv.handleAITest)
	mux.HandleFunc("/api/ai/compliance", srv.handleAICompliance)
	mux.HandleFunc("/api/ai/reviews", srv.handleAIReviews)

	// 原生对话框：选择本机 SSH 私钥文件
	mux.HandleFunc("/api/dialog/open-key", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		if app.ctx == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "桌面窗口尚未初始化"})
			return
		}
		defDir := ""
		if home, err := os.UserHomeDir(); err == nil {
			sshDir := filepath.Join(home, ".ssh")
			if st, err := os.Stat(sshDir); err == nil && st.IsDir() {
				defDir = sshDir
			}
		}
		selected, err := wailsrt.OpenFileDialog(app.ctx, wailsrt.OpenDialogOptions{
			Title:            "选择 SSH 私钥文件",
			DefaultDirectory: defDir,
			ShowHiddenFiles:  true,
			Filters: []wailsrt.FileFilter{
				{DisplayName: "私钥文件 (*.pem;*.key;id_*)", Pattern: "*.pem;*.key;id_*;*"},
				{DisplayName: "所有文件 (*.*)", Pattern: "*.*"},
			},
		})
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": selected, "canceled": selected == ""})
	})

	// 原生对话框：保存 HTML 巡检/合规报告
	mux.HandleFunc("/api/dialog/save-report", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		var req struct {
			RunID string `json:"run_id"`
			Mode  string `json:"mode"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)

		var run RunRecord
		if req.RunID != "" {
			rec, err := srv.store.GetRun(req.RunID)
			if err != nil {
				writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "未找到该巡检批次"})
				return
			}
			run = rec
		} else {
			runs, _ := srv.store.ListRuns(20)
			found := false
			for _, rec := range runs {
				if req.Mode == "" || rec.TaskType == req.Mode {
					run = rec
					found = true
					break
				}
			}
			if !found {
				writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "暂无可导出的巡检数据"})
				return
			}
		}
		mode := req.Mode
		if mode == "" {
			mode = run.TaskType
		}
		if mode == "" {
			mode = "daily"
		}
		prefix := "supool-daily"
		if mode == "compliance" {
			prefix = "supool-compliance"
		}
		defName := fmt.Sprintf("%s-%s.html", prefix, run.ID)
		savePath, err := wailsrt.SaveFileDialog(app.ctx, wailsrt.SaveDialogOptions{
			Title:           "导出离线 HTML 报告",
			DefaultFilename: defName,
			Filters: []wailsrt.FileFilter{
				{DisplayName: "HTML 报告 (*.html)", Pattern: "*.html"},
			},
		})
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if savePath == "" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true})
			return
		}
		htmlStr := buildReportHTML(run, srv.store.GetProfile(), mode)
		if err := os.WriteFile(savePath, []byte(htmlStr), 0644); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "写入文件失败: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": savePath})
	})

	// 原生对话框：保存任意弹出详情页为独立 HTML 文件
	mux.HandleFunc("/api/dialog/save-html", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		var req struct {
			Filename string `json:"filename"`
			Title    string `json:"title"`
			HTML     string `json:"html"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
			return
		}
		if strings.TrimSpace(req.HTML) == "" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "导出内容为空"})
			return
		}
		defName := strings.TrimSpace(req.Filename)
		// 清理 Windows 文件名非法字符
		for _, bad := range []string{"<", ">", ":", `"`, "/", "\\", "|", "?", "*"} {
			defName = strings.ReplaceAll(defName, bad, "_")
		}
		if defName == "" {
			defName = fmt.Sprintf("supool-detail-%s.html", time.Now().Format("20060102-150405"))
		}
		if !strings.HasSuffix(strings.ToLower(defName), ".html") {
			defName += ".html"
		}
		dlgTitle := strings.TrimSpace(req.Title)
		if dlgTitle == "" {
			dlgTitle = "导出详情页面为 HTML"
		}
		savePath, err := wailsrt.SaveFileDialog(app.ctx, wailsrt.SaveDialogOptions{
			Title:           dlgTitle,
			DefaultFilename: defName,
			Filters: []wailsrt.FileFilter{
				{DisplayName: "HTML 文件 (*.html)", Pattern: "*.html"},
			},
		})
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if savePath == "" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true})
			return
		}
		if err := os.WriteFile(savePath, []byte(req.HTML), 0644); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "写入文件失败: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": savePath})
	})

	// 原生对话框：保存 CSV 巡检明细
	mux.HandleFunc("/api/dialog/save-csv", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		var req struct {
			RunID string `json:"run_id"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)
		run, err := srv.store.GetRun(req.RunID)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "未找到该批次"})
			return
		}
		savePath, err := wailsrt.SaveFileDialog(app.ctx, wailsrt.SaveDialogOptions{
			Title:           "导出 CSV 明细",
			DefaultFilename: fmt.Sprintf("supool-%s.csv", run.ID),
			Filters: []wailsrt.FileFilter{
				{DisplayName: "CSV 文件 (*.csv)", Pattern: "*.csv"},
			},
		})
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if savePath == "" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true})
			return
		}
		if err := os.WriteFile(savePath, buildRunCSVBytes(run), 0644); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "写入 CSV 失败: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": savePath})
	})

	// 原生对话框：备份本地 SQLite 数据库
	mux.HandleFunc("/api/dialog/backup-db", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		_, _ = srv.store.db.Exec(`PRAGMA wal_checkpoint(TRUNCATE)`)
		data, err := os.ReadFile(srv.store.dbPath)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "读取数据库失败: " + err.Error()})
			return
		}
		defName := fmt.Sprintf("supool-backup-%s.db", time.Now().Format("20060102-150405"))
		savePath, err := wailsrt.SaveFileDialog(app.ctx, wailsrt.SaveDialogOptions{
			Title:           "备份本地 SQLite 数据库",
			DefaultFilename: defName,
			Filters: []wailsrt.FileFilter{
				{DisplayName: "SQLite 数据库 (*.db)", Pattern: "*.db"},
			},
		})
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if savePath == "" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true})
			return
		}
		if err := os.WriteFile(savePath, data, 0600); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "备份写入失败: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": savePath})
	})

	// Windows 开机自启动配置（写入 HKCU\Software\Microsoft\Windows\CurrentVersion\Run，无需管理员权限）
	mux.HandleFunc("/api/autostart", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "autostart": getAutoStartStatus()})
		case http.MethodPost:
			var req struct {
				Enabled bool `json:"enabled"`
				Silent  bool `json:"silent"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
				return
			}
			if err := setAutoStart(req.Enabled, req.Silent); err != nil {
				writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error(), "autostart": getAutoStartStatus()})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "autostart": getAutoStartStatus()})
		default:
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		}
	})

	// 隐藏主窗口到系统托盘
	mux.HandleFunc("/api/window/hide", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		go func() {
			app.hideToTray()
			if app.notifiedTray.CompareAndSwap(false, true) {
				app.showTrayNotification(
					"数普智能巡检服务 已隐藏到系统托盘",
					"定时巡检任务仍在后台继续运行。单击托盘图标恢复界面，右键菜单可退出程序。",
				)
			}
		}()
	})

	// 退出程序：标记真实退出并调用 Wails 原生 Quit，自动销毁托盘图标并落盘 SQLite
	mux.HandleFunc("/api/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		go func() {
			time.Sleep(120 * time.Millisecond)
			app.requestQuit()
		}()
	})

	mux.HandleFunc("/", srv.handleIndex)
	return mux
}

func main() {
	dbPathFlag := flag.String("db", "", "SQLite 数据库路径（默认保存在可执行文件同目录 supool.db）")
	startMinimized := flag.Bool("minimized", false, "启动时隐藏主窗口并静默驻留系统托盘（供开机自启动使用）")
	webview2PathFlag := flag.String("webview2-path", "", "可选：指定本地 WebView2 Fixed Version 离线运行库目录")
	flag.Parse()

	// 启动前检测 WebView2 Runtime（离线环境未安装时弹出中文引导并支持本地离线包安装）
	wv2Info, ok := ensureWebView2Ready(*webview2PathFlag)
	if !ok {
		os.Exit(0)
	}

	dbPath := *dbPathFlag
	if dbPath == "" {
		baseDir := "."
		if exe, err := os.Executable(); err == nil && !strings.Contains(exe, "go-build") {
			baseDir = filepath.Dir(exe)
		}
		dbPath = filepath.Join(baseDir, "supool.db")
		if _, err := os.Stat(dbPath); os.IsNotExist(err) {
			legacyDB := filepath.Join(baseDir, "shaofeng.db")
			if _, lerr := os.Stat(legacyDB); lerr == nil {
				dbPath = legacyDB
			}
		}
	}

	store, err := NewSQLStore(dbPath)
	if err != nil {
		log.Fatalf("初始化数据库失败: %v", err)
	}

	srv := &Server{
		store:        store,
		runner:       &RunManager{},
		defWorkers:   12,
		defTimeout:   12,
		webview2Info: wv2Info,
	}
	srv.startScheduler()

	app := &WailsApp{srv: srv, store: store, startHidden: *startMinimized}
	srv.onRunFinished = func(rec RunRecord) {
		if strings.HasPrefix(rec.Trigger, "定时:") || strings.HasPrefix(rec.Trigger, "定时立即:") || strings.HasPrefix(rec.Trigger, "托盘") {
			kind := "日常巡检"
			if rec.TaskType == "compliance" {
				kind = "等保三级合规检测"
			}
			app.showTrayNotification(
				fmt.Sprintf("数普智能巡检服务 %s完成（%s）", kind, rec.Trigger),
				fmt.Sprintf("在线 %d/%d 台 · 均分 %.1f · 严重 %d / 警告 %d", rec.Online, rec.Total, rec.AvgScore, rec.CritTotal, rec.WarnTotal),
			)
		}
	}
	mux := newAppMux(app)

	subFS, err := fs.Sub(webAssets, "frontend/dist")
	if err != nil {
		log.Fatalf("加载内嵌前端资源失败: %v", err)
	}

	err = wails.Run(&options.App{
		Title:            "数普智能巡检服务",
		Width:            1380,
		Height:           860,
		MinWidth:         1024,
		MinHeight:        680,
		StartHidden:      *startMinimized,
		BackgroundColour: &options.RGBA{R: 242, G: 246, B: 251, A: 255},
		AssetServer: &assetserver.Options{
			Assets:  subFS,
			Handler: mux,
		},
		OnStartup:     app.startup,
		OnBeforeClose: app.beforeClose,
		OnShutdown:    app.shutdown,
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "com.supool.aiops.v2",
			OnSecondInstanceLaunch: func(data options.SecondInstanceData) {
				app.showWindow()
			},
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			DisableWindowIcon:    false,
			WebviewBrowserPath:   wv2Info.BrowserPath,
		},
	})
	if err != nil {
		log.Fatalf("启动桌面窗口失败: %v", err)
	}
}
