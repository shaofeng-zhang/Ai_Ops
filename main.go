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
	21:    "FTP",
	23:    "Telnet",
	69:    "TFTP",
	111:   "rpcbind",
	135:   "MS-RPC",
	137:   "NetBIOS",
	138:   "NetBIOS",
	139:   "NetBIOS",
	445:   "SMB",
	512:   "rexec",
	513:   "rlogin",
	514:   "rsh",
	873:   "rsync",
	1433:  "SQL Server",
	2049:  "NFS",
	2181:  "ZooKeeper",
	2375:  "Docker 未加密 API",
	2376:  "Docker API",
	3306:  "MySQL",
	3389:  "RDP",
	5432:  "PostgreSQL",
	5900:  "VNC",
	6379:  "Redis",
	9200:  "Elasticsearch",
	11211: "Memcached",
	27017: "MongoDB",
}

// collectScript 日常巡检统一远端采集脚本（只读，跨发行版兼容）。
// 融合 linux_compliance_check.sh 的文件优先采集思路：支持国产及主流 Linux 发行版，
// 优先读取 /etc、/proc、/sys 伪文件，系统命令作为兜底；默认非 root 用户 sysadmin 自动 sudo -n 提权。
const collectScript = `
export LC_ALL=C

# 默认非 root 用户（如 sysadmin）具备无密码 sudo，自动静默提权采集特权项
SUDO=""
if [ "$(id -u)" -ne 0 ] && sudo -n true 2>/dev/null; then
    SUDO="sudo -n"
fi

os_get() {
    awk -F= -v k="$1" '$1==k {v=$2; gsub(/^"|"$/,"",v); print v; exit}' "$2" 2>/dev/null
}

OS_ID=""; OS_VER=""; OS_PRETTY=""
for _f in /etc/os-release /usr/lib/os-release /etc/kylin-release /etc/uos-release \
          /etc/openEuler-release /etc/anolis-release /etc/centos-release \
          /etc/redhat-release /etc/system-release /etc/SuSE-release; do
    [ -r "$_f" ] || continue
    _id=$(os_get ID "$_f"); _ver=$(os_get VERSION_ID "$_f"); _pretty=$(os_get PRETTY_NAME "$_f")
    [ -z "$_pretty" ] && _pretty=$(sed -n '1p' "$_f" 2>/dev/null)
    if [ -n "$_pretty" ] || [ -n "$_id" ]; then
        OS_ID="${_id:-unknown}"; OS_VER="$_ver"; OS_PRETTY="${_pretty:-unknown}"
        break
    fi
done
[ -z "$OS_ID" ] && [ -r /etc/debian_version ] && { OS_ID="debian"; OS_VER=$(sed -n '1p' /etc/debian_version); OS_PRETTY="Debian $OS_VER"; }
[ -z "$OS_PRETTY" ] && OS_PRETTY=$(uname -o 2>/dev/null)

IPS=""
if [ -r /proc/net/fib_trie ]; then
    IPS=$(awk '/^[ \t]*\|-- /{ip=$2} /32 host LOCAL/{if(ip!="") print ip; ip=""}' /proc/net/fib_trie 2>/dev/null \
        | grep -v '^127\.' | sort -u | tr '\n' ' ' | sed 's/ *$//')
fi
[ -z "$IPS" ] && IPS=$(hostname -I 2>/dev/null | sed 's/ *$//')

UP_DAYS=""
[ -r /proc/uptime ] && UP_DAYS=$(awk '{printf "%d", $1/86400}' /proc/uptime 2>/dev/null)

echo "===SYS==="
echo "HOSTNAME=$(cat /proc/sys/kernel/hostname 2>/dev/null || hostname 2>/dev/null)"
echo "OS=$OS_PRETTY"
echo "OS_ID=$OS_ID"
echo "OS_VER=$OS_VER"
echo "KERNEL=$(cat /proc/sys/kernel/osrelease 2>/dev/null || uname -r 2>/dev/null)"
echo "ARCH=$(uname -m 2>/dev/null)"
echo "UPTIME=$(uptime -p 2>/dev/null || uptime 2>/dev/null)"
echo "UP_DAYS=$UP_DAYS"
echo "IPS=$IPS"
echo "BOOT_TIME=$(who -b 2>/dev/null | awk '{print $3,$4}')"
echo "CPU_CORES=$(nproc 2>/dev/null || grep -c '^processor' /proc/cpuinfo 2>/dev/null)"
echo "CPU_MODEL=$(awk -F': ' '/model name/{print $2; exit}' /proc/cpuinfo 2>/dev/null)"
echo "LOAD=$(awk '{print $1,$2,$3}' /proc/loadavg 2>/dev/null)"
echo "PROCS=$(ps -e --no-headers 2>/dev/null | wc -l)"

echo "===KERNEL_BOOT==="
_newkln=$(ls -1 /boot/vmlinuz-* 2>/dev/null | grep -v 'rescue' | sort -V 2>/dev/null | tail -1)
[ -z "$_newkln" ] && _newkln=$(ls -1 /boot/vmlinuz-* 2>/dev/null | grep -v 'rescue' | sort | tail -1)
echo "LATEST_KERNEL=${_newkln##*/vmlinuz-}"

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
if command -v free >/dev/null 2>&1; then
    free -m 2>/dev/null | awk '/^Mem:/{print "MEM="$2,$3,$7} /^Swap:/{print "SWAP="$2,$3}'
elif [ -r /proc/meminfo ]; then
    awk '
        /^MemTotal:/{mt=int($2/1024)}
        /^MemAvailable:/{ma=int($2/1024)}
        /^MemFree:/{mf=int($2/1024)}
        /^SwapTotal:/{st=int($2/1024)}
        /^SwapFree:/{sf=int($2/1024)}
        END{
            avail=(ma>0?ma:mf)
            printf "MEM=%d %d %d\nSWAP=%d %d\n", mt, mt-avail, avail, st, st-sf
        }' /proc/meminfo 2>/dev/null
fi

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

echo "===TMP_MOUNT_SEC==="
for _d in /tmp /var/tmp /dev/shm; do
    if [ -d "$_d" ]; then
        _m=$(stat -c '%a' "$_d" 2>/dev/null)
        _o=$(awk -v m="$_d" '$2==m {print $4; exit}' /proc/mounts 2>/dev/null)
        echo "${_d}|${_m}|${_o}"
    fi
done

echo "===TOP_PROCS==="
ps -eo pid,pcpu,pmem,comm --sort=-pcpu 2>/dev/null | head -n 6

echo "===ZOMBIE==="
ps -eo stat,pid,comm 2>/dev/null | awk '$1 ~ /^Z/{print $2":"$3}' | head -n 10

echo "===FAILED_SVC==="
systemctl --failed --no-legend --no-pager 2>/dev/null | awk '{print $1}' | head -n 20

echo "===PLAIN_SVC==="
for _p in telnetd in.telnetd rshd in.rshd rlogind in.rlogind rexecd in.rexecd tftpd in.tftpd avahi-daemon cupsd rpcbind nfsd vsftpd; do
    if pgrep -x "$_p" >/dev/null 2>&1; then
        echo "$_p(running)"
    fi
done
systemctl list-unit-files --no-legend --no-pager 2>/dev/null \
    | grep -E '^(telnet|rsh|rexec|tftp|vsftpd|talk|ypbind|avahi-daemon|cups|rpcbind)' \
    | grep -E 'enabled' | awk '{print $1"(enabled)"}'

echo "===NET_DEV==="
awk 'NR>2 {gsub(":","",$1); if($3>0 || $11>0) print $1" rx_err="$3" tx_err="$11}' /proc/net/dev 2>/dev/null | head -n 10

echo "===CONN_STAT==="
($SUDO ss -ant 2>/dev/null || $SUDO netstat -ant 2>/dev/null) | awk 'NR>1{print $1}' | sort | uniq -c | head -n 10

echo "===LISTEN==="
if command -v ss >/dev/null 2>&1 || command -v netstat >/dev/null 2>&1; then
    ($SUDO ss -tuln 2>/dev/null || $SUDO netstat -tuln 2>/dev/null) | awk 'NR>1{print $1,$5}' | head -n 80
else
    for _f in /proc/net/tcp /proc/net/tcp6; do
        [ -r "$_f" ] || continue
        awk 'NR>1 && $4=="0A" {
            n=split($2,a,":"); h=tolower(a[n]); p=0
            for(i=1;i<=length(h);i++){c=index("0123456789abcdef",substr(h,i,1))-1; if(c<0)c=0; p=p*16+c}
            addr=(a[1]=="0100007F"||a[1]=="00000000000000000000000001000000")?"127.0.0.1":"0.0.0.0"
            print "tcp", addr":"p
        }' "$_f" 2>/dev/null
    done | sort -u | head -n 80
fi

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

echo "===KERNEL_SEC==="
for _k in net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.tcp_syncookies kernel.randomize_va_space fs.suid_dumpable kernel.dmesg_restrict kernel.yama.ptrace_scope; do
    _pf="/proc/sys/$(printf '%s' "$_k" | tr '.' '/')"
    if [ -r "$_pf" ]; then
        read -r _kv < "$_pf" 2>/dev/null
        echo "${_k}=${_kv}"
    fi
done

echo "===SESSION_SEC==="
_tm=$(grep -rhE 'TMOUT=' /etc/profile /etc/bashrc /etc/bash.bashrc /etc/profile.d 2>/dev/null \
    | grep -vE '^[[:space:]]*#' \
    | sed -n 's/.*TMOUT=["'\'']*\([0-9][0-9]*\).*/\1/p' | sort -n | head -1)
echo "TMOUT=$_tm"
_um=$(awk '$1=="UMASK"{print $2; exit}' /etc/login.defs 2>/dev/null)
echo "UMASK=$_um"

echo "===PATCH_STATE==="
_last=0
for _f in /var/log/dnf.log /var/log/yum.log /var/log/apt/history.log /var/log/unattended-upgrades/unattended-upgrades.log /var/log/zypper.log /var/log/pacman.log; do
    [ -r "$_f" ] || continue
    _t=$(stat -c %Y "$_f" 2>/dev/null)
    [ -n "$_t" ] && [ "$_t" -gt "$_last" ] && _last=$_t
done
if [ "$_last" -gt 0 ]; then
    _now=$(date +%s 2>/dev/null)
    echo "LAST_PATCH_DAYS=$(( (_now - _last) / 86400 ))"
else
    echo "LAST_PATCH_DAYS=-1"
fi

echo "===UID0==="
awk -F: '($3==0 && $1!="root"){print $1}' /etc/passwd 2>/dev/null

echo "===EMPTY_PWD_ACCTS==="
if $SUDO test -r /etc/shadow 2>/dev/null; then
    $SUDO awk -F: '($2==""){print $1}' /etc/shadow 2>/dev/null | head -n 10
fi

echo "===SSHD==="
($SUDO sshd -T 2>/dev/null || $SUDO grep -Ev '^[[:space:]]*(#|$)' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null) \
    | tr 'A-Z' 'a-z' \
    | grep -E '^(permitrootlogin|passwordauthentication|permitemptypasswords|maxauthtries|clientaliveinterval|clientalivecountmax|allowusers|denyusers|protocol|port)[[:space:]=]'

echo "===SEC_SVC==="
echo "firewalld=$(systemctl is-active firewalld 2>/dev/null)"
echo "ufw=$(systemctl is-active ufw 2>/dev/null)"
echo "iptables_rules=$($SUDO iptables -S 2>/dev/null | wc -l)"
echo "nft_drop=$($SUDO nft list ruleset 2>/dev/null | grep -cE 'policy[[:space:]]+drop')"
echo "selinux=$(getenforce 2>/dev/null || awk -F= '$1=="SELINUX"{print $2; exit}' /etc/selinux/config 2>/dev/null)"
echo "apparmor=$(cat /sys/module/apparmor/parameters/enabled 2>/dev/null || ($SUDO aa-status --enabled 2>/dev/null && echo Y || echo N))"
echo "kysec=$( ([ -e /sys/kernel/security/kysec ] || [ -d /etc/kysec ]) && echo enabled || echo disabled )"
echo "auditd=$( (pgrep -x auditd >/dev/null 2>&1 && echo active) || systemctl is-active auditd 2>/dev/null )"
echo "audit_rules=$($SUDO auditctl -l 2>/dev/null | grep -cE '^(-a|-w|-A) ')"
echo "journald=$( (pgrep -x systemd-journald >/dev/null 2>&1 && echo active) || systemctl is-active systemd-journald 2>/dev/null )"
echo "syslog_proc=$( (pgrep -x rsyslogd >/dev/null 2>&1 && echo rsyslogd) || (pgrep -x syslog-ng >/dev/null 2>&1 && echo syslog-ng) || echo none )"
echo "chronyd=$(systemctl is-active chronyd 2>/dev/null)"
echo "ntpd=$(systemctl is-active ntpd 2>/dev/null)"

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
	ID        string `json:"id"`
	Cat       string `json:"cat"`
	Title     string `json:"title"`
	Level     string `json:"level"`                // OK | WARN | CRIT | MANUAL | NA | NOPERM
	RiskLevel string `json:"risk_level,omitempty"` // 高 | 中 | 低（GB/T 22239-2019 风险等级）
	RawStatus string `json:"raw_status,omitempty"` // OK | PART | FAIL | MANUAL | NA | NOPERM
	Detail    string `json:"detail"`
	Advice    string `json:"advice"`
	Domain    string `json:"domain,omitempty"` // 等保合规执行标准 GB/T 22239-2019 九大控制域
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
	PartCnt     int            `json:"part_cnt,omitempty"`
	FailCnt     int            `json:"fail_cnt,omitempty"`
	ManualCnt   int            `json:"manual_cnt,omitempty"`
	NACnt       int            `json:"na_cnt,omitempty"`
	NoPermCnt   int            `json:"noperm_cnt,omitempty"`
	Sys         SysInfo        `json:"sys"`
	Metrics     Metrics        `json:"metrics"`
	Disks       []DiskInfo     `json:"disks"`
	Checks      []CheckItem    `json:"checks"`
	Details     map[string]any `json:"details,omitempty"`
}

type RunRecord struct {
	ID          string       `json:"id"`
	Time        string       `json:"time"`
	Trigger     string       `json:"trigger"`
	TaskType    string       `json:"task_type"` // daily | compliance
	Categories  []string     `json:"categories"`
	Total       int          `json:"total"`
	Online      int          `json:"online"`
	Offline     int          `json:"offline"`
	CritTotal   int          `json:"crit_total"`
	WarnTotal   int          `json:"warn_total"`
	OkTotal     int          `json:"ok_total"`
	PartTotal   int          `json:"part_total,omitempty"`
	FailTotal   int          `json:"fail_total,omitempty"`
	ManualTotal int          `json:"manual_total,omitempty"`
	NATotal     int          `json:"na_total,omitempty"`
	NoPermTotal int          `json:"noperm_total,omitempty"`
	AvgScore    float64      `json:"avg_score"`
	DurationMS  int64        `json:"duration_ms"`
	Results     []HostResult `json:"results"`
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

// newBatchID 生成历史报告批次号：年月日时间_4位随机字母（如 20261231024215_ABCD）
func newBatchID() string {
	const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	raw := make([]byte, 4)
	_, _ = rand.Read(raw)
	suffix := make([]byte, 4)
	for i := 0; i < 4; i++ {
		suffix[i] = letters[int(raw[i])%len(letters)]
	}
	return time.Now().Format("20060102150405") + "_" + string(suffix)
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
		`CREATE TABLE IF NOT EXISTS notifications (
			id TEXT PRIMARY KEY,
			title TEXT,
			message TEXT,
			level TEXT DEFAULT 'info',
			source TEXT DEFAULT '',
			acknowledged INTEGER DEFAULT 0,
			created_at TEXT,
			ack_at TEXT DEFAULT ''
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

func populateRunExtraCounts(rec *RunRecord) {
	if rec == nil {
		return
	}
	var part, fail, manual, na, noperm int
	for _, r := range rec.Results {
		if !r.Reachable {
			continue
		}
		part += r.PartCnt
		fail += r.FailCnt
		manual += r.ManualCnt
		na += r.NACnt
		noperm += r.NoPermCnt
	}
	rec.PartTotal = part
	rec.FailTotal = fail
	rec.ManualTotal = manual
	rec.NATotal = na
	rec.NoPermTotal = noperm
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
		populateRunExtraCounts(&rec)
		list = append(list, rec)
	}
	return list, nil
}

func (s *SQLStore) ListAllRuns() ([]RunRecord, error) {
	rows, err := s.db.Query(`SELECT id, time, trigger_name, task_type, categories, total, online, offline, crit_total, warn_total, ok_total, avg_score, duration_ms, results
		FROM runs ORDER BY time DESC`)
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
		populateRunExtraCounts(&rec)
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
	populateRunExtraCounts(&rec)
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

// 等保合规执行标准 GB/T 22239-2019 九大控制域
var complianceCategories = []string{"ident", "access", "audit", "intrusion", "malware", "kernel", "patch", "data", "privops"}

// checkOSEOL 对照 linux_compliance_check.sh 7.4 的发行版生命周期表判定是否超出官方支持期
func checkOSEOL(osID, osVer string) (eolYYYYMM int, expired bool) {
	id := strings.ToLower(strings.TrimSpace(osID))
	major := strings.SplitN(strings.TrimSpace(osVer), ".", 2)[0]
	switch id {
	case "rhel", "redhat", "ol", "oracle":
		switch major {
		case "6":
			eolYYYYMM = 202011
		case "7":
			eolYYYYMM = 202406
		case "8":
			eolYYYYMM = 202905
		case "9":
			eolYYYYMM = 203205
		}
	case "centos":
		switch major {
		case "6":
			eolYYYYMM = 202011
		case "7":
			eolYYYYMM = 202406
		case "8":
			eolYYYYMM = 202112
		}
	case "rocky", "almalinux":
		switch major {
		case "8":
			eolYYYYMM = 202905
		case "9":
			eolYYYYMM = 203205
		}
	case "ubuntu":
		switch major {
		case "16":
			eolYYYYMM = 202104
		case "18":
			eolYYYYMM = 202305
		case "20":
			eolYYYYMM = 202505
		case "22":
			eolYYYYMM = 202704
		case "24":
			eolYYYYMM = 202904
		case "26":
			eolYYYYMM = 203104
		}
	case "debian":
		switch major {
		case "9":
			eolYYYYMM = 202206
		case "10":
			eolYYYYMM = 202406
		case "11":
			eolYYYYMM = 202608
		case "12":
			eolYYYYMM = 202806
		case "13":
			eolYYYYMM = 203006
		}
	case "sles", "sled":
		switch major {
		case "12":
			eolYYYYMM = 202710
		case "15":
			eolYYYYMM = 203107
		}
	case "opensuse-leap", "opensuse":
		if major == "15" {
			eolYYYYMM = 202512
		}
	}
	if eolYYYYMM == 0 {
		return 0, false
	}
	nowYM := time.Now().Year()*100 + int(time.Now().Month())
	return eolYYYYMM, eolYYYYMM < nowYM
}

func evaluateHost(h Host, raw string, th Thresholds, latencyMS int64, fp string, taskType string, catSet map[string]bool) HostResult {
	if taskType == "compliance" && strings.Contains(raw, "===COMPLIANCE_ROWS===") {
		return evaluateComplianceScriptOutput(h, raw, latencyMS, fp)
	}

	sec := parseSections(raw)
	sysKV := parseKV(sec["SYS"])
	memKV := parseKV(sec["MEM"])
	svcKV := parseKV(sec["SEC_SVC"])
	cfgKV := parseKV(sec["CONFIG_BASIC"])
	kbootKV := parseKV(sec["KERNEL_BOOT"])
	ksecKV := parseKV(sec["KERNEL_SEC"])
	sessKV := parseKV(sec["SESSION_SEC"])
	patchKV := parseKV(sec["PATCH_STATE"])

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

	sshdCfg := make(map[string]string)
	for _, line := range sec["SSHD"] {
		parts := reSplitKV.Split(strings.TrimSpace(line), 2)
		if len(parts) == 2 {
			sshdCfg[parts[0]] = parts[1]
		}
	}

	checks := []CheckItem{}
	addCheck := func(id, cat, domain, title, level, detail, advice string) {
		checks = append(checks, CheckItem{ID: id, Cat: cat, Domain: domain, Title: title, Level: level, Detail: detail, Advice: advice})
	}

	// ============ 日常巡检评估（taskType == "daily"，结合 linux_compliance_check.sh 强化运维与安全基线检查） ============
	if taskType == "daily" {
		if want("sys") {
			ipInfo := sysKV["IPS"]
			if ipInfo != "" {
				ipInfo = " | IP " + ipInfo
			}
			addCheck("D01", "系统", "", "基础系统信息", "OK",
				fmt.Sprintf("主机 %s | %s | 内核 %s | %s | 运行 %s%s | 进程数 %s",
					sysKV["HOSTNAME"], sysKV["OS"], sysKV["KERNEL"], sysKV["ARCH"], sysKV["UPTIME"], ipInfo, sysKV["PROCS"]),
				"")

			// D01B 操作系统维保周期与内核一致性（结合脚本 7.1 / 7.4）
			eolYM, isEOL := checkOSEOL(sysKV["OS_ID"], sysKV["OS_VER"])
			latestK := strings.TrimSpace(kbootKV["LATEST_KERNEL"])
			curK := strings.TrimSpace(sysKV["KERNEL"])
			needReboot := latestK != "" && curK != "" && latestK != curK
			switch {
			case isEOL:
				extra := ""
				if needReboot {
					extra = fmt.Sprintf("；已安装新内核 %s 尚未重启生效", latestK)
				}
				addCheck("D01B", "系统", "", "系统维保周期与内核一致性", "WARN",
					fmt.Sprintf("%s 已超出官方支持期（EOL: %d）%s", sysKV["OS"], eolYM, extra),
					"制定操作系统升级或扩展支持方案，避免失去安全补丁维护")
			case needReboot:
				addCheck("D01B", "系统", "", "系统维保周期与内核一致性", "WARN",
					fmt.Sprintf("当前运行内核 %s，/boot 已安装更新内核 %s（待重启生效）", curK, latestK),
					"在维护窗口安排重启以使最新内核安全补丁生效")
			default:
				eolNote := "支持周期需人工核对厂商矩阵"
				if eolYM > 0 {
					eolNote = fmt.Sprintf("官方支持期内（EOL: %d）", eolYM)
				}
				addCheck("D01B", "系统", "", "系统维保周期与内核一致性", "OK",
					fmt.Sprintf("%s（%s）；运行内核 %s 与最新已安装内核一致", sysKV["OS"], eolNote, curK), "")
			}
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

			// D09B 临时目录粘滞位与挂载选项检查（结合脚本 2.7 / 6.2）
			var tmpIssues []string
			for _, line := range sec["TMP_MOUNT_SEC"] {
				parts := strings.Split(strings.TrimSpace(line), "|")
				if len(parts) < 3 {
					continue
				}
				dir, modeStr, opts := parts[0], parts[1], parts[2]
				if len(modeStr) < 4 || (modeStr[0] != '1' && modeStr[0] != '3' && modeStr[0] != '5' && modeStr[0] != '7') {
					tmpIssues = append(tmpIssues, fmt.Sprintf("%s(缺粘滞位,权限=%s)", dir, modeStr))
				}
				if opts != "" {
					var miss []string
					for _, reqOpt := range []string{"noexec", "nosuid", "nodev"} {
						if !strings.Contains(opts, reqOpt) {
							miss = append(miss, reqOpt)
						}
					}
					if len(miss) > 0 {
						tmpIssues = append(tmpIssues, fmt.Sprintf("%s(挂载缺 %s)", dir, strings.Join(miss, ",")))
					}
				}
			}
			if len(tmpIssues) > 0 {
				addCheck("D09B", "磁盘/inode/IO", "", "临时目录安全挂载与粘滞位", "WARN",
					strings.Join(tmpIssues, "；"),
					"为 /tmp、/var/tmp、/dev/shm 设置粘滞位（chmod 1777）并配置 noexec,nosuid,nodev 挂载选项")
			} else if len(sec["TMP_MOUNT_SEC"]) > 0 {
				addCheck("D09B", "磁盘/inode/IO", "", "临时目录安全挂载与粘滞位", "OK",
					"/tmp、/var/tmp、/dev/shm 粘滞位与挂载安全选项正常", "")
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
			exposedSet := map[string]bool{}
			var exposed []string
			hasCritPort := false
			for _, line := range sec["LISTEN"] {
				trimmed := strings.TrimSpace(line)
				if trimmed == "" {
					continue
				}
				listenCnt++
				fields := strings.Fields(trimmed)
				if len(fields) >= 2 {
					if m := reListen.FindStringSubmatch(fields[1]); len(m) == 3 {
						portNum, _ := strconv.Atoi(m[2])
						if svcName, ok := highRiskPorts[portNum]; ok {
							label := fmt.Sprintf("%d(%s)", portNum, svcName)
							if !exposedSet[label] {
								exposedSet[label] = true
								exposed = append(exposed, label)
								if portNum == 23 || portNum == 2375 || portNum == 512 || portNum == 513 || portNum == 514 {
									hasCritPort = true
								}
							}
						}
					}
				}
			}
			addCheck("D11", "网络/端口", "", "监听端口与连接", "OK", fmt.Sprintf("监听项 %d 个；连接状态: %s", listenCnt, strings.Join(sec["CONN_STAT"], " | ")), "")

			// D11B 对外暴露高危端口检查（结合脚本 4.4）
			if len(exposed) > 0 {
				lvl := "WARN"
				if hasCritPort {
					lvl = "CRIT"
				}
				addCheck("D11B", "网络/端口", "", "对外暴露高危端口检查", lvl,
					"全网监听高危端口: "+strings.Join(exposed, ", "),
					"关闭非必要端口或将服务绑定至 127.0.0.1/内网 IP，并配置主机防火墙访问白名单")
			} else {
				addCheck("D11B", "网络/端口", "", "对外暴露高危端口检查", "OK",
					"未发现 FTP/Telnet/SMB/RPC/Docker/数据库/缓存等高危端口全网暴露", "")
			}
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

			// D13B 明文与非必要系统服务检查（结合脚本 1.13 / 4.2）
			var plainSvcs []string
			hasPlainCrit := false
			for _, s := range sec["PLAIN_SVC"] {
				t := strings.TrimSpace(s)
				if t == "" {
					continue
				}
				plainSvcs = append(plainSvcs, t)
				low := strings.ToLower(t)
				if strings.Contains(low, "telnet") || strings.Contains(low, "rsh") || strings.Contains(low, "rlogin") || strings.Contains(low, "rexec") || strings.Contains(low, "tftp") {
					hasPlainCrit = true
				}
			}
			if len(plainSvcs) > 0 {
				lvl := "WARN"
				if hasPlainCrit {
					lvl = "CRIT"
				}
				addCheck("D13B", "服务/进程", "", "明文与非必要系统服务", lvl,
					"检测到运行或自启项: "+strings.Join(plainSvcs, ", "),
					"按业务必要性关闭并禁用非必要服务：systemctl disable --now <服务名>")
			} else {
				addCheck("D13B", "服务/进程", "", "明文与非必要系统服务", "OK",
					"未发现 telnet/rsh/tftp/avahi/cups/rpcbind/nfs 等明文或非必要服务", "")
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

			// D15B 审计与日志守护进程状态（结合脚本 3.1~3.3）
			auditOn := svcKV["auditd"] == "active"
			journalOn := svcKV["journald"] == "active"
			syslogProc := svcKV["syslog_proc"]
			auditRules := parseInt(svcKV["audit_rules"], 0)
			if !auditOn || (!journalOn && (syslogProc == "" || syslogProc == "none")) {
				addCheck("D15B", "日志", "", "审计与日志守护进程状态", "WARN",
					fmt.Sprintf("auditd=%s(规则 %d 条), journald=%s, syslog=%s", svcKV["auditd"], auditRules, svcKV["journald"], syslogProc),
					"启用并保持 auditd 及系统日志服务运行：systemctl enable --now auditd systemd-journald")
			} else {
				addCheck("D15B", "日志", "", "审计与日志守护进程状态", "OK",
					fmt.Sprintf("auditd=active(规则 %d 条), journald=%s, syslog=%s", auditRules, svcKV["journald"], syslogProc), "")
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

			// D16B 特权 UID=0 与空口令账户检查（结合脚本 1.7 / 1.9）
			uid0 := cleanLines(sec["UID0"])
			emptyPwd := cleanLines(sec["EMPTY_PWD_ACCTS"])
			if len(uid0) > 0 || len(emptyPwd) > 0 {
				var parts []string
				if len(uid0) > 0 {
					parts = append(parts, "非 root 的 UID=0 账户: "+strings.Join(uid0, ", "))
				}
				if len(emptyPwd) > 0 {
					parts = append(parts, "空口令账户: "+strings.Join(emptyPwd, ", "))
				}
				addCheck("D16B", "安全", "", "特权与空口令账户检查", "CRIT",
					strings.Join(parts, "；"),
					"立即核查并锁定异常特权或空口令账户：passwd -l <user> / usermod -L <user>")
			} else {
				addCheck("D16B", "安全", "", "特权与空口令账户检查", "OK",
					"UID=0 仅 root 唯一，未发现空口令账户", "")
			}

			// D16C SSH、主机防火墙与强制访问控制状态（结合脚本 1.16 / 2.11 / 4.6）
			fwOn := svcKV["firewalld"] == "active" || svcKV["ufw"] == "active" || parseInt(svcKV["iptables_rules"], 0) > 3 || parseInt(svcKV["nft_drop"], 0) > 0
			seLow := strings.ToLower(strings.TrimSpace(svcKV["selinux"]))
			aaLow := strings.ToLower(strings.TrimSpace(svcKV["apparmor"]))
			macOn := seLow == "enforcing" || aaLow == "y" || aaLow == "enabled" || svcKV["kysec"] == "enabled"
			rootLogin := sshdCfg["permitrootlogin"]
			emptySSH := sshdCfg["permitemptypasswords"]
			var secIssues []string
			secLvl := "OK"
			if emptySSH == "yes" {
				secLvl = "CRIT"
				secIssues = append(secIssues, "SSH PermitEmptyPasswords=yes")
			}
			if rootLogin == "yes" {
				if secLvl != "CRIT" {
					secLvl = "WARN"
				}
				secIssues = append(secIssues, "SSH PermitRootLogin=yes")
			}
			if !fwOn {
				if secLvl == "OK" {
					secLvl = "WARN"
				}
				secIssues = append(secIssues, "主机防火墙未启用")
			}
			if !macOn {
				if secLvl == "OK" {
					secLvl = "WARN"
				}
				secIssues = append(secIssues, fmt.Sprintf("MAC 未强制(SELinux=%s,AppArmor=%s)", svcKV["selinux"], svcKV["apparmor"]))
			}
			if len(secIssues) > 0 {
				addCheck("D16C", "安全", "", "SSH / 防火墙 / 强制访问控制", secLvl,
					strings.Join(secIssues, "；"),
					"收紧 sshd_config（PermitRootLogin no、PermitEmptyPasswords no），启用主机防火墙及 SELinux/AppArmor/KySec")
			} else {
				addCheck("D16C", "安全", "", "SSH / 防火墙 / 强制访问控制", "OK",
					fmt.Sprintf("SSH PermitRootLogin=%s；主机防火墙已启用；MAC 已启用（SELinux=%s, AppArmor=%s, KySec=%s）",
						rootLogin, svcKV["selinux"], svcKV["apparmor"], svcKV["kysec"]), "")
			}

			// D16D 安全补丁更新时效（结合脚本 7.1）
			patchDays := parseInt(patchKV["LAST_PATCH_DAYS"], -1)
			switch {
			case patchDays < 0:
				addCheck("D16D", "安全", "", "安全补丁更新时效", "OK", "未检测到包管理器更新日志（离线/镜像环境请人工核查补丁台账）", "")
			case patchDays > 90:
				addCheck("D16D", "安全", "", "安全补丁更新时效", "WARN",
					fmt.Sprintf("最近一次软件包/补丁操作距今 %d 天（>90 天）", patchDays),
					"建议定期开展漏洞扫描并在维护窗口更新安全补丁")
			default:
				addCheck("D16D", "安全", "", "安全补丁更新时效", "OK",
					fmt.Sprintf("最近一次软件包/补丁操作距今 %d 天（≤90 天）", patchDays), "")
			}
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

			// D18B 关键内核安全参数巡检（结合脚本 6.1 / 6.4 / 6.5 / 6.6 / 6.7 / 6.8）
			if len(ksecKV) > 0 {
				var kBad []string
				checkEq := func(k, exp string) {
					if v, ok := ksecKV[k]; ok && v != "" && v != exp {
						kBad = append(kBad, fmt.Sprintf("%s=%s(期望%s)", k, v, exp))
					}
				}
				checkEq("net.ipv4.ip_forward", "0")
				checkEq("net.ipv4.tcp_syncookies", "1")
				checkEq("kernel.randomize_va_space", "2")
				checkEq("fs.suid_dumpable", "0")
				checkEq("kernel.dmesg_restrict", "1")
				if v, ok := ksecKV["kernel.yama.ptrace_scope"]; ok && v != "" && parseInt(v, 0) < 1 {
					kBad = append(kBad, fmt.Sprintf("kernel.yama.ptrace_scope=%s(期望≥1)", v))
				}
				if len(kBad) > 0 {
					addCheck("D18B", "配置", "", "关键内核安全参数", "WARN",
						"偏离基线: "+strings.Join(kBad, "；"),
						"在 /etc/sysctl.d/99-gb22239.conf 写入安全内核参数并执行 sysctl --system")
				} else {
					addCheck("D18B", "配置", "", "关键内核安全参数", "OK",
						fmt.Sprintf("关键内核安全参数（共核查 %d 项：ip_forward/syncookies/ASLR/suid_dumpable/dmesg_restrict 等）均正常", len(ksecKV)), "")
				}
			}

			// D18C 会话超时与默认 umask 配置（结合脚本 1.11 / 2.8）
			tmout := parseInt(sessKV["TMOUT"], 0)
			cai := parseInt(sshdCfg["clientaliveinterval"], 0)
			umaskStr := strings.TrimSpace(sessKV["UMASK"])
			var sessIssues []string
			if (tmout <= 0 || tmout > 600) && (cai <= 0 || cai > 600) {
				sessIssues = append(sessIssues, fmt.Sprintf("会话超时未收紧(TMOUT=%ds, ClientAliveInterval=%ds)", tmout, cai))
			}
			if umaskStr != "027" && umaskStr != "077" && umaskStr != "0027" && umaskStr != "0077" {
				sessIssues = append(sessIssues, fmt.Sprintf("默认 UMASK=%s(建议 027/077)", umaskStr))
			}
			if len(sessIssues) > 0 {
				addCheck("D18C", "配置", "", "会话超时与默认 umask", "WARN",
					strings.Join(sessIssues, "；"),
					"配置 /etc/profile.d/tmout.sh（TMOUT=600）与 /etc/login.defs（UMASK 027）")
			} else {
				addCheck("D18C", "配置", "", "会话超时与默认 umask", "OK",
					fmt.Sprintf("TMOUT=%ds, SSH ClientAliveInterval=%ds, UMASK=%s", tmout, cai, umaskStr), "")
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
		"top_procs":       cleanLines(sec["TOP_PROCS"]),
		"listen_ports":    cleanLines(sec["LISTEN"]),
		"conn_stat":       cleanLines(sec["CONN_STAT"]),
		"net_dev_errors":  cleanLines(sec["NET_DEV"]),
		"oom_events":      cleanLines(sec["OOM_EVENTS"]),
		"sys_err_log":     cleanLines(sec["SYS_ERR_LOG"]),
		"logged_users":    cleanLines(sec["LOGGED_USERS"]),
		"failed_logins":   parseInt(strings.Join(sec["FAILED_LOGINS"], ""), 0),
		"var_log_size":    strings.Join(cleanLines(sec["LOG_SIZE"]), ""),
		"ntp_sync":        cfgKV["ntp_sync"],
		"ulimit_n":        cfgKV["ulimit_n"],
		"file_nr":         cfgKV["file_nr"],
		"ro_mounts":       cleanLines(sec["RO_MOUNTS"]),
		"ips":             sysKV["IPS"],
		"os_id":           sysKV["OS_ID"],
		"os_ver":          sysKV["OS_VER"],
		"latest_kernel":   kbootKV["LATEST_KERNEL"],
		"last_patch_days": parseInt(patchKV["LAST_PATCH_DAYS"], -1),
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

	if taskType == "compliance" {
		script := buildRemoteComplianceScript(catSet)
		stdout, stderr, err := runRemoteScript(wrap.target, script, timeout+60*time.Second)
		if !strings.Contains(stdout, "===COMPLIANCE_ROWS===") {
			msg := strings.TrimSpace(stderr)
			if msg == "" && err != nil {
				msg = err.Error()
			}
			if msg == "" {
				msg = "远程合规检测脚本输出为空"
			}
			return HostResult{
				Key: fmt.Sprintf("%s:%d", h.IP, h.Port), HostID: h.ID, Group: h.Group, Name: h.Name, IP: h.IP, Port: h.Port,
				Status: "FAIL", Reachable: false, Error: msg, Fingerprint: wrap.fingerprint, CritCnt: 1, Disks: []DiskInfo{}, Checks: []CheckItem{},
			}
		}
		return evaluateComplianceScriptOutput(h, stdout, time.Since(start).Milliseconds(), wrap.fingerprint)
	}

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
			rCur, okCur := rank[item.Level]
			rOld, okOld := rank[oi.Level]
			if !okCur || !okOld {
				continue
			}
			if rCur > rOld {
				res.Worse = append(res.Worse, fmt.Sprintf("%s (%s) [%s] %s: %s -> %s", c.Name, c.IP, item.ID, item.Title, oi.Level, item.Level))
			} else if rCur < rOld {
				res.Better = append(res.Better, fmt.Sprintf("%s (%s) [%s] %s: %s -> %s", c.Name, c.IP, item.ID, item.Title, oi.Level, item.Level))
			}
		}
	}
	return res
}

// ---------------------- 安全加固（等保合规执行标准 GB/T 22239-2019 在线修改 + sudo 提权） ----------------------

type HardenFix struct {
	Title  string
	Impact string
	Build  func(detail string) string
}

var hardenFixes = map[string]HardenFix{
	// ===== 等保合规执行标准 GB/T 22239-2019 检查项在线加固 =====
	"1.2": {
		Title:  "配置密码复杂度策略（pwquality）",
		Impact: "在 /etc/security/pwquality.conf 中配置 minlen=8 与 minclass=3。仅影响后续新建账户与修改密码操作，不影响存量口令登录。",
		Build: func(string) string {
			return `mkdir -p /etc/security/pwquality.conf.d && printf '%s\n' 'minlen = 8' 'minclass = 3' > /etc/security/pwquality.conf.d/99-gb22239.conf && chmod 644 /etc/security/pwquality.conf.d/99-gb22239.conf && echo DONE`
		},
	},
	"1.3": {
		Title:  "收紧密码最大有效期（90 天）",
		Impact: "修改 /etc/login.defs 中 PASS_MAX_DAYS 为 90。影响新建用户及后续改密周期，长期未改密的存量账号需配合 chage 调整并注意过期风险。",
		Build: func(string) string {
			return `(grep -qE '^[[:space:]]*PASS_MAX_DAYS' /etc/login.defs && sed -i 's/^[[:space:]]*PASS_MAX_DAYS.*/PASS_MAX_DAYS   90/' /etc/login.defs || echo 'PASS_MAX_DAYS   90' >> /etc/login.defs) && echo DONE`
		},
	},
	"1.4": {
		Title:  "配置密码最短使用周期（1 天）",
		Impact: "修改 /etc/login.defs 中 PASS_MIN_DAYS 为 1，防止用户修改密码后立即改回原口令。",
		Build: func(string) string {
			return `(grep -qE '^[[:space:]]*PASS_MIN_DAYS' /etc/login.defs && sed -i 's/^[[:space:]]*PASS_MIN_DAYS.*/PASS_MIN_DAYS   1/' /etc/login.defs || echo 'PASS_MIN_DAYS   1' >> /etc/login.defs) && echo DONE`
		},
	},
	"1.5": {
		Title:  "配置密码到期提醒（7 天）",
		Impact: "修改 /etc/login.defs 中 PASS_WARN_AGE 为 7，密码到期前 7 天登录时提前提示，无业务中断风险。",
		Build: func(string) string {
			return `(grep -qE '^[[:space:]]*PASS_WARN_AGE' /etc/login.defs && sed -i 's/^[[:space:]]*PASS_WARN_AGE.*/PASS_WARN_AGE   7/' /etc/login.defs || echo 'PASS_WARN_AGE   7' >> /etc/login.defs) && echo DONE`
		},
	},
	"1.11": {
		Title:  "配置登录连接超时自动退出",
		Impact: "写入 /etc/profile.d/tmout.sh（TMOUT=600）并配置 SSH ClientAliveInterval=300、ClientAliveCountMax=2。空闲会话超时会被自动断开，可能影响长时间交互式手动任务。",
		Build: func(string) string {
			return `printf '%s\n' 'export TMOUT=600' 'readonly TMOUT' > /etc/profile.d/tmout.sh && chmod 644 /etc/profile.d/tmout.sh && (grep -q '^ClientAliveInterval' /etc/ssh/sshd_config && sed -i 's/^ClientAliveInterval.*/ClientAliveInterval 300/' /etc/ssh/sshd_config || echo 'ClientAliveInterval 300' >> /etc/ssh/sshd_config) && (grep -q '^ClientAliveCountMax' /etc/ssh/sshd_config && sed -i 's/^ClientAliveCountMax.*/ClientAliveCountMax 2/' /etc/ssh/sshd_config || echo 'ClientAliveCountMax 2' >> /etc/ssh/sshd_config) && (sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null) || true); echo DONE`
		},
	},
	"1.16": {
		Title:  "禁止 root 直接 SSH 远程登录",
		Impact: "将 /etc/ssh/sshd_config 中 PermitRootLogin 设为 no 并重载 sshd。若运维依赖 root 直接 SSH 登录将被拒绝，请务必先确认普通运维用户（如 sysadmin）+sudo 可正常登录提权。",
		Build: func(string) string {
			return `(grep -qE '^#*PermitRootLogin' /etc/ssh/sshd_config && sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config || echo 'PermitRootLogin no' >> /etc/ssh/sshd_config) && sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true) && echo DONE`
		},
	},
	"2.6": {
		Title:  "限制 su 命令访问范围（pam_wheel）",
		Impact: "在 /etc/pam.d/su 中启用 pam_wheel.so use_uid。启用后仅 wheel/root 组成员可使用 su 切换用户，请确认运维账号已加入对应特权组。",
		Build: func(string) string {
			return `cp -a /etc/pam.d/su /etc/pam.d/su.bak.gb22239 2>/dev/null; (grep -qE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so' /etc/pam.d/su || (sed -i 's/^#[[:space:]]*\(auth[[:space:]]*required[[:space:]]*pam_wheel\.so.*\)/\1/' /etc/pam.d/su; grep -qE '^[[:space:]]*auth[[:space:]]+required[[:space:]]+pam_wheel\.so' /etc/pam.d/su || echo 'auth required pam_wheel.so use_uid' >> /etc/pam.d/su)) && echo DONE`
		},
	},
	"2.8": {
		Title:  "收紧用户默认 umask 为 027",
		Impact: "将 /etc/login.defs 中 UMASK 设为 027 并写入 /etc/profile.d/umask.sh。新建文件将对其他用户无权限，请确认无共享目录业务依赖 022 权限。",
		Build: func(string) string {
			return `(grep -qE '^[[:space:]]*UMASK' /etc/login.defs && sed -i 's/^[[:space:]]*UMASK.*/UMASK           027/' /etc/login.defs || echo 'UMASK           027' >> /etc/login.defs) && printf '%s\n' 'umask 027' > /etc/profile.d/umask.sh && chmod 644 /etc/profile.d/umask.sh && echo DONE`
		},
	},
	"2.10": {
		Title:  "修正关键系统文件权限与属主",
		Impact: "将 /etc/passwd、/etc/shadow、/etc/group、/etc/gshadow、/etc/sudoers、/etc/login.defs、/etc/ssh/sshd_config、/etc/audit/auditd.conf 与 grub.cfg 权限收紧为标准基线值。",
		Build: func(string) string {
			return `chmod 644 /etc/passwd /etc/group /etc/login.defs && chmod 600 /etc/shadow /etc/gshadow /etc/ssh/sshd_config && chmod 440 /etc/sudoers && (chmod 640 /etc/audit/auditd.conf 2>/dev/null || true) && (chmod 600 /boot/grub2/grub.cfg /boot/grub/grub.cfg 2>/dev/null || true) && echo DONE`
		},
	},
	"3.2": {
		Title:  "启用 auditd 审计服务并开机自启",
		Impact: "启动并设置 auditd 开机自启。开启审计会带来少量磁盘 I/O 与日志占用，请确认 /var/log/audit 空间充足。",
		Build: func(string) string {
			return `systemctl enable --now auditd && echo DONE`
		},
	},
	"3.3": {
		Title:  "启用 rsyslog / syslog-ng 日志服务",
		Impact: "启动并设置 rsyslog 或 syslog-ng 开机自启，保障系统日志持续落盘。",
		Build: func(string) string {
			return `(systemctl enable --now rsyslog 2>/dev/null || systemctl enable --now syslog-ng 2>/dev/null) && echo DONE`
		},
	},
	"3.10": {
		Title:  "配置关键文件与删除行为审计规则",
		Impact: "在 /etc/audit/rules.d/99-gb22239.rules 中写入 passwd/shadow/group/gshadow/sudoers/sshd_config/pam.d/su/sudo 及文件删除系统调用审计规则并加载。",
		Build: func(string) string {
			return `mkdir -p /etc/audit/rules.d && printf '%s\n' '-w /etc/passwd -p wa -k identity' '-w /etc/shadow -p wa -k identity' '-w /etc/group -p wa -k identity' '-w /etc/gshadow -p wa -k identity' '-w /etc/sudoers -p wa -k scope' '-w /etc/ssh/sshd_config -p wa -k sshd' '-w /etc/pam.d -p wa -k pam' '-w /usr/bin/sudo -p x -k priv_cmd' '-w /bin/su -p x -k priv_cmd' '-a always,exit -F arch=b64 -S unlink,unlinkat,rename,renameat -F auid>=1000 -F auid!=4294967295 -k delete' > /etc/audit/rules.d/99-gb22239.rules && (augenrules --load 2>/dev/null || service auditd restart 2>/dev/null || systemctl restart auditd 2>/dev/null || true) && echo DONE`
		},
	},
	"4.6": {
		Title:  "启用主机防火墙",
		Impact: "启用 firewalld 或 ufw 默认可能阻断未放行的业务端口。操作前请务必放行 SSH(22) 及核心业务端口，避免业务中断。",
		Build: func(string) string {
			return `(systemctl enable --now firewalld 2>/dev/null || (ufw allow 22/tcp 2>/dev/null; ufw --force enable 2>/dev/null)) && echo DONE`
		},
	},
	"6.1": {
		Title:  "应用内核安全基线参数",
		Impact: "写入 /etc/sysctl.d/99-gb22239.conf（关闭 IP 转发/重定向/源路由，启用 SYN Cookie/ASLR=2/dmesg_restrict/ptrace_scope=1 等）并加载。若该主机为容器宿主机或路由器，请勿关闭 ip_forward。",
		Build: func(string) string {
			return `printf '%s\n' 'net.ipv4.ip_forward = 0' 'net.ipv6.conf.all.forwarding = 0' 'net.ipv4.conf.all.accept_redirects = 0' 'net.ipv4.conf.default.accept_redirects = 0' 'net.ipv4.conf.all.send_redirects = 0' 'net.ipv4.conf.all.accept_source_route = 0' 'net.ipv4.conf.all.log_martians = 1' 'net.ipv4.conf.all.rp_filter = 1' 'net.ipv4.icmp_echo_ignore_broadcasts = 1' 'net.ipv4.icmp_ignore_bogus_error_responses = 1' 'net.ipv4.tcp_syncookies = 1' 'kernel.randomize_va_space = 2' 'fs.suid_dumpable = 0' 'kernel.dmesg_restrict = 1' 'kernel.kptr_restrict = 1' 'kernel.yama.ptrace_scope = 1' > /etc/sysctl.d/99-gb22239.conf && sysctl --system >/dev/null 2>&1; echo DONE`
		},
	},
	"6.4": {
		Title:  "关闭 IPv4/IPv6 路由转发",
		Impact: "设置 net.ipv4.ip_forward=0 与 net.ipv6.conf.all.forwarding=0。若主机运行 Docker/K8s 或充当网关/NAT 节点请勿执行，否则将导致容器或转发网络中断。",
		Build: func(string) string {
			return `printf '%s\n' 'net.ipv4.ip_forward = 0' 'net.ipv6.conf.all.forwarding = 0' > /etc/sysctl.d/99-gb22239-forward.conf && sysctl -w net.ipv4.ip_forward=0 && (sysctl -w net.ipv6.conf.all.forwarding=0 2>/dev/null || true) && echo DONE`
		},
	},
	"6.5": {
		Title:  "启用 SYN Cookie 防护",
		Impact: "设置 net.ipv4.tcp_syncookies=1 并持久化，用于抵御 SYN Flood 攻击，通常不影响正常业务。",
		Build: func(string) string {
			return `echo 'net.ipv4.tcp_syncookies = 1' > /etc/sysctl.d/99-gb22239-syncookies.conf && sysctl -w net.ipv4.tcp_syncookies=1 && echo DONE`
		},
	},
	"6.6": {
		Title:  "限制核心转储（Core Dump）",
		Impact: "设置 fs.suid_dumpable=0 并在 /etc/security/limits.d/99-core.conf 中配置 * hard core 0。应用崩溃时将不再生成 core 文件。",
		Build: func(string) string {
			return `mkdir -p /etc/security/limits.d && echo '* hard core 0' > /etc/security/limits.d/99-core.conf && echo 'fs.suid_dumpable = 0' > /etc/sysctl.d/99-gb22239-coredump.conf && sysctl -w fs.suid_dumpable=0 && echo DONE`
		},
	},
	"6.7": {
		Title:  "启用完全地址空间布局随机化（ASLR）",
		Impact: "设置 kernel.randomize_va_space=2 并持久化，提高内存漏洞利用难度，对绝大多数应用透明。",
		Build: func(string) string {
			return `echo 'kernel.randomize_va_space = 2' > /etc/sysctl.d/99-gb22239-aslr.conf && sysctl -w kernel.randomize_va_space=2 && echo DONE`
		},
	},
	"6.8": {
		Title:  "限制 ptrace 进程调试",
		Impact: "设置 kernel.yama.ptrace_scope=1 并持久化。非父子进程将无法通过 gdb/strace 附加调试，排障需 root 权限。",
		Build: func(string) string {
			return `echo 'kernel.yama.ptrace_scope = 1' > /etc/sysctl.d/99-gb22239-ptrace.conf && sysctl -w kernel.yama.ptrace_scope=1 && echo DONE`
		},
	},
	"6.11": {
		Title:  "收紧 GRUB 配置文件权限",
		Impact: "将 /boot/grub2/grub.cfg 或 /boot/grub/grub.cfg 权限收紧为 600；内核引导参数 audit=1 建议维护窗口人工确认后更新 grub。",
		Build: func(string) string {
			return `(chmod 600 /boot/grub2/grub.cfg 2>/dev/null || chmod 600 /boot/grub/grub.cfg 2>/dev/null || chmod 600 /boot/grub/grub.conf 2>/dev/null) && echo DONE`
		},
	},
	"9.4": {
		Title:  "禁止 root 远程登录（清理共享特权登录风险）",
		Impact: "将 PermitRootLogin 设为 no 并重载 sshd。请先确保普通运维账户（如 sysadmin）+sudo 可正常远程登录。",
		Build: func(string) string {
			return `(grep -qE '^#*PermitRootLogin' /etc/ssh/sshd_config && sed -i 's/^#*PermitRootLogin.*/PermitRootLogin no/' /etc/ssh/sshd_config || echo 'PermitRootLogin no' >> /etc/ssh/sshd_config) && sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || true) && echo DONE`
		},
	},

	// ===== 兼容旧批次历史编号（S02 ~ S11） =====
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
  echo "当前用户 $(id -un) 权限不足，无法执行系统配置修改，请检查账号权限或手动登录主机处理。" >&2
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
			ID:         newBatchID(),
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
		populateRunExtraCounts(&rec)
		err := srv.store.InsertRun(rec, sysCfg.KeepHistory)

		srv.runner.mu.Lock()
		srv.runner.running = false
		if err != nil {
			srv.runner.lastErr = err.Error()
		}
		srv.runner.mu.Unlock()

		if err == nil {
			kind := "日常巡检"
			if rec.TaskType == "compliance" {
				kind = "等保合规检测"
			}
			lvl := "success"
			if rec.CritTotal > 0 || rec.Offline > 0 {
				lvl = "warn"
			}
			_, _ = srv.store.AddNotification(NotificationRecord{
				Title:   fmt.Sprintf("%s已完成（%s）", kind, rec.Trigger),
				Message: fmt.Sprintf("批次 %s · 在线 %d/%d 台 · 均分 %.1f · 严重 %d / 警告 %d / 正常 %d", rec.ID, rec.Online, rec.Total, rec.AvgScore, rec.CritTotal, rec.WarnTotal, rec.OkTotal),
				Level:   lvl,
				Source:  kind,
			})
			if srv.onRunFinished != nil {
				srv.onRunFinished(rec)
			}
		} else {
			_, _ = srv.store.AddNotification(NotificationRecord{
				Title:   "巡检任务结果落盘失败",
				Message: err.Error(),
				Level:   "error",
				Source:  "巡检引擎",
			})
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

// ---------------------- 报告生成（日常详细报告 + 等保合规执行标准 GB/T 22239-2019 报告） ----------------------

func complianceStatusText(c CheckItem) string {
	switch c.RawStatus {
	case "OK":
		return "合规"
	case "PART":
		return "部分合规"
	case "FAIL":
		if c.RiskLevel == "高" {
			return "高风险不合规"
		}
		return "不合规"
	case "MANUAL":
		return "待人工确认"
	case "NA":
		return "不适用"
	case "NOPERM":
		return "无法检测"
	}
	return c.Level
}

func buildReportHTML(run RunRecord, prof ReportProfile, mode string, aiReviews ...AIComplianceReview) string {
	populateRunExtraCounts(&run)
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
			title = "等保合规检测报告"
		}
	} else {
		if isDaily {
			title += " · 日常巡检详细报告"
		} else {
			title += " · 等保合规报告"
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
.badge{display:inline-block;padding:1px 7px;border-radius:99px;font-size:11px;font-weight:600;white-space:nowrap}
.b-OK{background:#dcfce7;color:#15803d}.b-WARN{background:#fef3c7;color:#b45309}.b-CRIT,.b-FAIL{background:#fee2e2;color:#b91c1c}
.b-MANUAL{background:#e0f2fe;color:#0369a1}.b-NA{background:#f1f5f9;color:#475569}.b-NOPERM{background:#f3e8ff;color:#6b21a8}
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
	b.WriteString(fmt.Sprintf("主机 %d / 在线 %d / 失败 %d &nbsp; 严重 %d / 警告 %d / 合规 %d &nbsp; 平均分 %.1f &nbsp; 耗时 %dms",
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
		// 等保合规报告
		b.WriteString("<div class=\"kpi\">")
		b.WriteString(fmt.Sprintf("<div>等保合规率<b>%.1f%%</b></div>", run.AvgScore))
		b.WriteString(fmt.Sprintf("<div>在线主机<b>%d / %d</b></div>", run.Online, run.Total))
		b.WriteString(fmt.Sprintf("<div>高风险不合规<b style=\"color:#b91c1c\">%d</b></div>", run.CritTotal))
		b.WriteString(fmt.Sprintf("<div>部分合规 / 中低风险<b style=\"color:#b45309\">%d</b></div>", run.WarnTotal))
		b.WriteString(fmt.Sprintf("<div>合规项<b style=\"color:#15803d\">%d</b></div>", run.OkTotal))
		if run.ManualTotal > 0 {
			b.WriteString(fmt.Sprintf("<div>待人工确认<b style=\"color:#0369a1\">%d</b></div>", run.ManualTotal))
		}
		if run.NATotal+run.NoPermTotal > 0 {
			b.WriteString(fmt.Sprintf("<div>不适用 / 无法检测<b style=\"color:#475569\">%d / %d</b></div>", run.NATotal, run.NoPermTotal))
		}
		b.WriteString("</div>")

		b.WriteString("<h2>一、等保合规控制域汇总</h2>")
		domainSet := map[string]bool{}
		var domains []string
		for _, d := range complianceDomains {
			domainSet[d.Name] = true
			domains = append(domains, d.Name)
		}
		// 兼容旧批次可能存在的其他控制域（如“集中管控”）
		for _, r := range run.Results {
			for _, c := range r.Checks {
				if c.Domain != "" && !domainSet[c.Domain] {
					domainSet[c.Domain] = true
					domains = append(domains, c.Domain)
				}
			}
		}

		b.WriteString("<table><thead><tr><th>主机</th><th>状态</th><th>合规率</th>")
		for _, d := range domains {
			b.WriteString("<th>" + html.EscapeString(d) + "</th>")
		}
		b.WriteString("<th>高危/警告</th></tr></thead><tbody>")
		for _, r := range run.Results {
			if !r.Reachable {
				b.WriteString(fmt.Sprintf("<tr><td>%s (%s)</td><td><span class=\"badge b-FAIL\">FAIL</span></td><td>0%%</td><td colspan=\"%d\">%s</td><td>-</td></tr>",
					html.EscapeString(r.Name), html.EscapeString(r.IP), len(domains), html.EscapeString(r.Error)))
				continue
			}
			b.WriteString(fmt.Sprintf("<tr><td>%s (%s:%d)</td><td><span class=\"badge b-%s\">%s</span></td><td>%d%%</td>",
				html.EscapeString(r.Name), html.EscapeString(r.IP), r.Port, r.Status, r.Status, r.Score))
			for _, d := range domains {
				okCnt, badCnt, manualCnt := 0, 0, 0
				for _, c := range r.Checks {
					if c.Domain == d {
						switch c.Level {
						case "OK":
							okCnt++
						case "CRIT", "WARN":
							badCnt++
						case "MANUAL":
							manualCnt++
						}
					}
				}
				if badCnt > 0 {
					b.WriteString(fmt.Sprintf("<td style=\"color:#b91c1c\">不合规(%d)</td>", badCnt))
				} else if okCnt > 0 {
					b.WriteString(fmt.Sprintf("<td style=\"color:#15803d\">合规(%d)</td>", okCnt))
				} else if manualCnt > 0 {
					b.WriteString(fmt.Sprintf("<td style=\"color:#0369a1\">待确认(%d)</td>", manualCnt))
				} else {
					b.WriteString("<td>-</td>")
				}
			}
			b.WriteString(fmt.Sprintf("<td>%d / %d</td></tr>", r.CritCnt, r.WarnCnt))
		}
		b.WriteString("</tbody></table>")

		b.WriteString("<h2>二、等保合规逐项核查明细</h2>")
		for _, r := range run.Results {
			if !r.Reachable {
				continue
			}
			b.WriteString(fmt.Sprintf("<h3>%s（%s:%d）— 合规率 %d%%（合规 %d / 高危 %d / 警告 %d / 待确认 %d）</h3>",
				html.EscapeString(r.Name), html.EscapeString(r.IP), r.Port, r.Score, r.OkCnt, r.CritCnt, r.WarnCnt, r.ManualCnt))
			b.WriteString("<table><thead><tr><th>编号</th><th>控制域</th><th>检查项</th><th>等级</th><th>合规状态</th><th>当前核查结果</th><th>整改建议</th></tr></thead><tbody>")
			for _, c := range r.Checks {
				riskTxt := c.RiskLevel
				if riskTxt == "" {
					riskTxt = "-"
				}
				b.WriteString(fmt.Sprintf("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td><span class=\"badge b-%s\">%s</span></td><td>%s</td><td>%s</td></tr>",
					html.EscapeString(c.ID), html.EscapeString(c.Domain), html.EscapeString(c.Title),
					html.EscapeString(riskTxt), c.Level, html.EscapeString(complianceStatusText(c)),
					strings.ReplaceAll(html.EscapeString(c.Detail), "\n", "<br>"),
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

	if len(aiReviews) > 0 {
		b.WriteString("<h2>三、关联 AI 修改意见汇总</h2>")
		for idx, rec := range aiReviews {
			b.WriteString(fmt.Sprintf("<h3>%d. %s · %s · %s（%s）</h3>",
				idx+1, html.EscapeString(rec.ID), html.EscapeString(rec.Scope), html.EscapeString(rec.Model), html.EscapeString(rec.CreatedAt)))
			if strings.TrimSpace(rec.Summary) != "" {
				b.WriteString("<div class=\"meta\">评估摘要：" + html.EscapeString(rec.Summary) + "</div>")
			}
			if len(rec.Items) > 0 {
				b.WriteString("<table><thead><tr><th>优先级</th><th>主机</th><th>检查项</th><th>当前结果</th><th>AI 修改意见</th><th>参考命令</th></tr></thead><tbody>")
				for _, it := range rec.Items {
					b.WriteString(fmt.Sprintf("<tr><td><span class=\"badge b-%s\">%s</span></td><td>%s</td><td><b>%s</b> %s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>",
						html.EscapeString(it.Level), html.EscapeString(it.Priority),
						html.EscapeString(it.Host), html.EscapeString(it.CheckID), html.EscapeString(it.Title),
						html.EscapeString(it.CurrentDetail),
						strings.ReplaceAll(html.EscapeString(it.FixSteps), "\n", "<br>"),
						func() string {
							if it.FixCommand == "" {
								return "-"
							}
							return "<code>" + strings.ReplaceAll(html.EscapeString(it.FixCommand), "\n", "<br>") + "</code>"
						}()))
				}
				b.WriteString("</tbody></table>")
			}
		}
	}

	b.WriteString("<div class=\"meta\" style=\"margin-top:24px\">由数普智能巡检服务（SUPOOL）生成 · 等保合规 / 日常巡检分离版</div>")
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
	aiReviews, _ := srv.store.ListAIReviews(0)
	notifications, _ := srv.store.ListNotifications(0)
	unreadNotifs := srv.store.CountUnreadNotifications()

	srv.runner.mu.Lock()
	runStatus := map[string]any{
		"running": srv.runner.running,
		"done":    srv.runner.done,
		"total":   srv.runner.total,
		"error":   srv.runner.lastErr,
	}
	srv.runner.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"hosts":                safeHosts,
		"thresholds":           srv.store.GetThresholds(),
		"profile":              srv.store.GetProfile(),
		"sys_config":           srv.store.GetSysConfig(srv.defWorkers, srv.defTimeout),
		"ai_config":            srv.store.GetSafeAIConfig(),
		"ai_reviews":           aiReviews,
		"offline_engine":       buildOfflineEngineInfo(false),
		"notifications":        notifications,
		"unread_notifications": unreadNotifs,
		"notify_auto_close_sec": NotifyAutoCloseSeconds,
		"autostart":            getAutoStartStatus(),
		"webview2":             srv.webview2Info,
		"baseline_run_id":      baseID,
		"latest_run":           latest,
		"latest_daily":         latestDaily,
		"latest_compliance":    latestCompliance,
		"diff":                 diff,
		"history":              briefs,
		"last7":                last7,
		"schedules":            schedules,
		"tickets":              tickets,
		"run_status":           runStatus,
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

func (srv *Server) resolveRunForExport(runID, mode string) (RunRecord, string, error) {
	var run RunRecord
	if runID != "" {
		rec, err := srv.store.GetRun(runID)
		if err != nil {
			return RunRecord{}, "", errors.New("未找到该巡检批次")
		}
		run = rec
	} else {
		runs, _ := srv.store.ListRuns(50)
		found := false
		for _, rec := range runs {
			if mode == "" || rec.TaskType == mode {
				run = rec
				found = true
				break
			}
		}
		if !found {
			return RunRecord{}, "", errors.New("暂无可导出的巡检数据")
		}
	}
	if mode == "" {
		mode = run.TaskType
	}
	if mode == "" {
		mode = "daily"
	}
	return run, mode, nil
}

func sanitizeFilename(name, fallback string) string {
	name = strings.TrimSpace(name)
	for _, bad := range []string{"<", ">", ":", `"`, "/", "\\", "|", "?", "*"} {
		name = strings.ReplaceAll(name, bad, "_")
	}
	if name == "" {
		return fallback
	}
	return name
}

func (srv *Server) handleReportWord(w http.ResponseWriter, r *http.Request) {
	run, mode, err := srv.resolveRunForExport(r.URL.Query().Get("run_id"), r.URL.Query().Get("mode"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	var linkedAI []AIComplianceReview
	if mode == "compliance" {
		linkedAI, _ = srv.store.ListAIReviewsByRunID(run.ID)
	}
	docx, err := buildReportDOCX(run, srv.store.GetProfile(), mode, linkedAI...)
	if err != nil {
		http.Error(w, "生成 Word 报告失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	prefix := "supool-daily"
	if mode == "compliance" {
		prefix = "supool-compliance"
	}
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.docx"`, prefix, run.ID))
	_, _ = w.Write(docx)
}

func (srv *Server) handleReportPrintHTML(w http.ResponseWriter, r *http.Request) {
	run, mode, err := srv.resolveRunForExport(r.URL.Query().Get("run_id"), r.URL.Query().Get("mode"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	var linkedAI []AIComplianceReview
	if mode == "compliance" {
		linkedAI, _ = srv.store.ListAIReviewsByRunID(run.ID)
	}
	htmlStr := buildReportHTML(run, srv.store.GetProfile(), mode, linkedAI...)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(htmlStr))
}

func (srv *Server) handleDetailWord(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "方法不支持", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		Filename string              `json:"filename"`
		Title    string              `json:"title"`
		SubText  string              `json:"sub_text"`
		Sections []WordCustomSection `json:"sections"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&req); err != nil {
		http.Error(w, "请求格式错误", http.StatusBadRequest)
		return
	}
	docx, err := buildCustomDOCX(req.Title, req.SubText, srv.store.GetProfile(), req.Sections)
	if err != nil {
		http.Error(w, "生成 Word 失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	fname := sanitizeFilename(req.Filename, fmt.Sprintf("supool-detail-%s.docx", time.Now().Format("20060102150405")))
	if !strings.HasSuffix(strings.ToLower(fname), ".docx") {
		fname += ".docx"
	}
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	_, _ = w.Write(docx)
}

func (srv *Server) findAIReview(id string) (AIComplianceReview, error) {
	list, err := srv.store.ListAIReviews(0)
	if err != nil || len(list) == 0 {
		return AIComplianceReview{}, errors.New("暂无可导出的 AI 评估记录")
	}
	if id == "" {
		return list[0], nil
	}
	for _, rec := range list {
		if rec.ID == id {
			return rec, nil
		}
	}
	return AIComplianceReview{}, errors.New("未找到指定的 AI 评估记录")
}

func (srv *Server) handleAIWord(w http.ResponseWriter, r *http.Request) {
	rec, err := srv.findAIReview(r.URL.Query().Get("id"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	docx, err := buildAIReviewDOCX(rec, srv.store.GetProfile())
	if err != nil {
		http.Error(w, "生成 AI Word 报告失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s.docx"`, sanitizeFilename(rec.ID, newAIBatchID())))
	_, _ = w.Write(docx)
}

func (srv *Server) handleExportAllJSON(w http.ResponseWriter, r *http.Request) {
	data, err := buildAllDataJSON(srv.store)
	if err != nil {
		http.Error(w, "导出 JSON 失败: "+err.Error(), http.StatusInternalServerError)
		return
	}
	fname := fmt.Sprintf("supool-all-data-%s.json", time.Now().Format("20060102-150405"))
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, fname))
	_, _ = w.Write(data)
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
			"error":     "当前登录用户权限不足，无法执行在线修改，请确认账号具备管理权限或在维护窗口手动执行建议命令。",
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
		label = "等保合规检测"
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
	mux.HandleFunc("/api/report/word", srv.handleReportWord)
	mux.HandleFunc("/api/report/print-html", srv.handleReportPrintHTML)
	mux.HandleFunc("/api/export/detail-word", srv.handleDetailWord)
	mux.HandleFunc("/api/export/ai-word", srv.handleAIWord)
	mux.HandleFunc("/api/data/export-json", srv.handleExportAllJSON)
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
	mux.HandleFunc("/api/ai/analyze", srv.handleAIAnalyze)
	mux.HandleFunc("/api/ai/harden-advice", srv.handleAIHardenAdvice)
	mux.HandleFunc("/api/ai/reviews", srv.handleAIReviews)
	mux.HandleFunc("/api/offline-engine/info", srv.handleOfflineEngineInfo)
	mux.HandleFunc("/api/notifications", srv.handleNotifications)
	mux.HandleFunc("/api/notifications/ack", srv.handleNotificationsAck)

	openSSHKeyDialog := func() (string, error) {
		defDir := ""
		if home, err := os.UserHomeDir(); err == nil {
			sshDir := filepath.Join(home, ".ssh")
			if st, err := os.Stat(sshDir); err == nil && st.IsDir() {
				defDir = sshDir
			}
		}
		return wailsrt.OpenFileDialog(app.ctx, wailsrt.OpenDialogOptions{
			Title:            "选择 SSH 私钥文件",
			DefaultDirectory: defDir,
			ShowHiddenFiles:  true,
			Filters: []wailsrt.FileFilter{
				{DisplayName: "私钥文件 (*.pem;*.key;id_*)", Pattern: "*.pem;*.key;id_*;*"},
				{DisplayName: "所有文件 (*.*)", Pattern: "*.*"},
			},
		})
	}

	// 原生对话框：选择本机 SSH 私钥文件路径
	mux.HandleFunc("/api/dialog/open-key", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		if app.ctx == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "桌面窗口尚未初始化"})
			return
		}
		selected, err := openSSHKeyDialog()
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": selected, "canceled": selected == ""})
	})

	// 原生对话框：选择本机 SSH 私钥文件并直接读取内容回填（解决 WebView2 下 <input type=file> 不可用问题）
	mux.HandleFunc("/api/dialog/open-key-content", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		if app.ctx == nil {
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "桌面窗口尚未初始化"})
			return
		}
		selected, err := openSSHKeyDialog()
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		if selected == "" {
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "canceled": true})
			return
		}
		st, err := os.Stat(selected)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "读取私钥文件失败: " + err.Error()})
			return
		}
		if st.Size() > 256*1024 {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "所选文件超过 256KB，请确认是否为有效的 SSH 私钥文件"})
			return
		}
		raw, err := os.ReadFile(selected)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "读取私钥文件失败: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"canceled": false,
			"path":     selected,
			"filename": filepath.Base(selected),
			"content":  string(raw),
		})
	})

	// 原生对话框：导出巡检 / 等保合规 Word (.docx) 报告
	mux.HandleFunc("/api/dialog/save-word", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		var req struct {
			RunID string `json:"run_id"`
			Mode  string `json:"mode"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)

		run, mode, err := srv.resolveRunForExport(req.RunID, req.Mode)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		prefix := "supool-daily"
		if mode == "compliance" {
			prefix = "supool-compliance"
		}
		defName := fmt.Sprintf("%s-%s.docx", prefix, run.ID)
		savePath, err := wailsrt.SaveFileDialog(app.ctx, wailsrt.SaveDialogOptions{
			Title:           "导出 Word 报告",
			DefaultFilename: defName,
			Filters: []wailsrt.FileFilter{
				{DisplayName: "Word 文档 (*.docx)", Pattern: "*.docx"},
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
		if !strings.HasSuffix(strings.ToLower(savePath), ".docx") {
			savePath += ".docx"
		}
		var linkedAI []AIComplianceReview
		if mode == "compliance" {
			linkedAI, _ = srv.store.ListAIReviewsByRunID(run.ID)
		}
		docxBytes, err := buildReportDOCX(run, srv.store.GetProfile(), mode, linkedAI...)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "生成 Word 报告失败: " + err.Error()})
			return
		}
		if err := os.WriteFile(savePath, docxBytes, 0644); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "写入文件失败: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": savePath})
	})

	// 原生对话框：导出任意详情弹窗为 Word (.docx)
	mux.HandleFunc("/api/dialog/save-detail-word", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		var req struct {
			Filename string              `json:"filename"`
			Title    string              `json:"title"`
			SubText  string              `json:"sub_text"`
			Sections []WordCustomSection `json:"sections"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "请求格式错误"})
			return
		}
		defName := sanitizeFilename(req.Filename, fmt.Sprintf("supool-detail-%s.docx", time.Now().Format("20060102-150405")))
		if !strings.HasSuffix(strings.ToLower(defName), ".docx") {
			defName += ".docx"
		}
		savePath, err := wailsrt.SaveFileDialog(app.ctx, wailsrt.SaveDialogOptions{
			Title:           "导出详情为 Word 文档",
			DefaultFilename: defName,
			Filters: []wailsrt.FileFilter{
				{DisplayName: "Word 文档 (*.docx)", Pattern: "*.docx"},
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
		if !strings.HasSuffix(strings.ToLower(savePath), ".docx") {
			savePath += ".docx"
		}
		docxBytes, err := buildCustomDOCX(req.Title, req.SubText, srv.store.GetProfile(), req.Sections)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "生成 Word 失败: " + err.Error()})
			return
		}
		if err := os.WriteFile(savePath, docxBytes, 0644); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "写入文件失败: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": savePath})
	})

	// 原生对话框：导出 AI 合规评估与修改意见为 Word (.docx)
	mux.HandleFunc("/api/dialog/save-ai-word", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		var req struct {
			ID string `json:"id"`
		}
		_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)
		rec, err := srv.findAIReview(req.ID)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		defName := sanitizeFilename(rec.ID, newAIBatchID()) + ".docx"
		savePath, err := wailsrt.SaveFileDialog(app.ctx, wailsrt.SaveDialogOptions{
			Title:           "导出 AI 合规评估 Word 报告",
			DefaultFilename: defName,
			Filters: []wailsrt.FileFilter{
				{DisplayName: "Word 文档 (*.docx)", Pattern: "*.docx"},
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
		if !strings.HasSuffix(strings.ToLower(savePath), ".docx") {
			savePath += ".docx"
		}
		docxBytes, err := buildAIReviewDOCX(rec, srv.store.GetProfile())
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "生成 Word 报告失败: " + err.Error()})
			return
		}
		if err := os.WriteFile(savePath, docxBytes, 0644); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "写入文件失败: " + err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": savePath})
	})

	// 原生对话框：导出所有巡检数据与等保数据为 JSON 文件
	mux.HandleFunc("/api/dialog/export-json", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
			return
		}
		data, err := buildAllDataJSON(srv.store)
		if err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "汇总数据失败: " + err.Error()})
			return
		}
		defName := fmt.Sprintf("supool-all-data-%s.json", time.Now().Format("20060102-150405"))
		savePath, err := wailsrt.SaveFileDialog(app.ctx, wailsrt.SaveDialogOptions{
			Title:           "保存所有巡检与等保数据为 JSON",
			DefaultFilename: defName,
			Filters: []wailsrt.FileFilter{
				{DisplayName: "JSON 文件 (*.json)", Pattern: "*.json"},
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
		if !strings.HasSuffix(strings.ToLower(savePath), ".json") {
			savePath += ".json"
		}
		if err := os.WriteFile(savePath, data, 0644); err != nil {
			writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "写入 JSON 失败: " + err.Error()})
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
				kind = "等保合规检测"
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
