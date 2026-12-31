package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"
)

// OfflineEngineName 数普离线智能运维专家引擎统一标识
const OfflineEngineName = "数普离线智能运维专家引擎 (offline)"

// OfflineEngineVersion 离线专家引擎规则库版本
const OfflineEngineVersion = "v1.5.0"

// OfflineEngineRule 离线专家引擎单条知识规则（供模块页面展示与检索）
type OfflineEngineRule struct {
	ID           string `json:"id"`
	Scope        string `json:"scope"`    // daily | compliance
	Category     string `json:"category"` // 日常巡检大类或等保合规控制域
	Title        string `json:"title"`
	RiskAnalysis string `json:"risk_analysis"`
	FixSteps     string `json:"fix_steps"`
	FixCommand   string `json:"fix_command"`
	RollbackHint string `json:"rollback_hint"`
}

// OfflineEngineInfo 数普离线智能运维专家引擎状态与能力元数据
type OfflineEngineInfo struct {
	Name            string              `json:"name"`
	Version         string              `json:"version"`
	Mode            string              `json:"mode"`
	Status          string              `json:"status"`
	Description     string              `json:"description"`
	DailyRuleCount  int                 `json:"daily_rule_count"`
	CompRuleCount   int                 `json:"comp_rule_count"`
	TotalRuleCount  int                 `json:"total_rule_count"`
	SupportedOS     []string            `json:"supported_os"`
	DailyCategories []string            `json:"daily_categories"`
	CompDomains     []string            `json:"comp_domains"`
	Rules           []OfflineEngineRule `json:"rules,omitempty"`
}

type dailyOpsKnowledge struct {
	Category     string
	Title        string
	RiskAnalysis string
	FixSteps     string
	FixCommand   string
	RollbackHint string
}

// dailyOpsKnowledgeBase 覆盖 Linux 日常运维巡检 9 大类全部 28 项检查的离线专家知识库
var dailyOpsKnowledgeBase = map[string]dailyOpsKnowledge{
	"D01": {
		Category:     "系统",
		Title:        "基础系统信息",
		RiskAnalysis: "基础系统信息反映主机发行版、内核、运行时长与主机名状态，可用于核对资产台账与变更一致性。",
		FixSteps:     "1. 定期核对主机名、IP 与 CMDB 资产台账一致；2. 关注超长运行时间主机的内核安全补丁计划。",
		FixCommand:   "hostnamectl && uname -a && uptime",
		RollbackHint: "只读核查命令，无业务影响。",
	},
	"D01B": {
		Category:     "系统",
		Title:        "系统维保周期与内核一致性",
		RiskAnalysis: "操作系统超出官方维保周期（EOL）将不再获得安全补丁；已安装新内核但未重启会导致高危内核漏洞修复尚未生效。",
		FixSteps:     "1. 对已过 EOL 系统制定升级或国产化/LTS 迁移计划，短期内加强边界防火墙与入侵防护隔离；2. 对内核版本不一致主机，在业务维护窗口重启加载最新内核并验证核心服务恢复。",
		FixCommand:   "cat /etc/os-release && uname -r && rpm -q kernel 2>/dev/null || dpkg -l 'linux-image-*' 2>/dev/null | grep ^ii",
		RollbackHint: "重启前保留旧内核引导项（GRUB 默认保留最近 2~3 个内核），如新内核异常可在重启时选旧内核回退。",
	},
	"D02": {
		Category:     "CPU",
		Title:        "CPU 使用率",
		RiskAnalysis: "CPU 持续高占用会导致应用响应变慢、请求超时甚至监控探针假死，也可能由异常死循环或恶意挖矿进程引起。",
		FixSteps:     "1. 使用 top/ps 定位 CPU 占用最高的进程与线程；2. 核实是否为正常业务批处理或恶意异常进程；3. 对异常业务进程采集堆栈（jstack/pprof/perf）后限流或重启，必要时横向扩容。",
		FixCommand:   "ps -eo pid,ppid,user,%cpu,%mem,etime,cmd --sort=-%cpu | head -n 15",
		RollbackHint: "避免直接 kill -9 数据库或核心业务进程，优先排查日志并在维护窗口优雅重启。",
	},
	"D03": {
		Category:     "CPU",
		Title:        "系统负载 (1m/核数)",
		RiskAnalysis: "系统负载高于 CPU 核数说明存在大量处于可运行态或不可中断睡眠态（D 状态）的进程，通常由 CPU 争抢或磁盘/NFS IO 阻塞引发。",
		FixSteps:     "1. 使用 vmstat 与 mpstat 判断是 CPU 饱和（us/sy 高）还是 IO 等待（wa 高）；2. 排查处于 D 状态的进程及阻塞设备；3. 优化并发线程数或解除存储瓶颈。",
		FixCommand:   "vmstat 1 5 && ps -eo pid,stat,user,comm,wchan:32 | grep -E ' [DR]'",
		RollbackHint: "诊断命令只读；调整应用线程池或内核调度参数前请备份原配置。",
	},
	"D04": {
		Category:     "CPU",
		Title:        "CPU IO Wait",
		RiskAnalysis: "CPU IO Wait 偏高意味着处理器大量时间在等待磁盘或存储响应，会显著拖慢数据库事务与日志落盘性能。",
		FixSteps:     "1. 使用 iostat 识别高延迟或高 util% 的具体块设备；2. 用 iotop/pidstat 定位高频读写进程；3. 检查磁盘健康（SMART/RAID 降级）、日志刷盘频率或迁移高 IO 目录至 SSD。",
		FixCommand:   "iostat -xz 1 3 2>/dev/null || pidstat -d 1 3",
		RollbackHint: "如需调整磁盘调度算法或挂载参数，先在单机低峰期验证并记录原值。",
	},
	"D05": {
		Category:     "内存/Swap",
		Title:        "内存使用率",
		RiskAnalysis: "可用物理内存持续紧张将触发内核频繁回收页缓存与 Swap 换页，严重时触发 OOM Killer 强制杀掉核心业务进程。",
		FixSteps:     "1. 列出内存占用前十进程，区分业务常驻内存（RSS）与页缓存（buff/cache）；2. 核查是否存在内存泄漏（RSS 随时间单调增长）；3. 合理配置 JVM/容器内存上限（-Xmx/memory.max）或扩容物理内存。",
		FixCommand:   "free -m && ps -eo pid,user,%mem,rss,vsz,cmd --sort=-%mem | head -n 15",
		RollbackHint: "生产环境谨慎执行 drop_caches，避免导致数据库缓存击穿引发抖动。",
	},
	"D06": {
		Category:     "内存/Swap",
		Title:        "Swap 使用率",
		RiskAnalysis: "Swap 活跃使用说明物理内存曾出现压力或存在冷内存换出，高频换入换出（si/so）会引发业务延迟骤增。",
		FixSteps:     "1. 排查占用 Swap 最多的进程；2. 结合 vm.swappiness 参数（数据库主机建议设为 1~10）优化换页倾向；3. 评估物理内存扩容或释放内存泄漏进程。",
		FixCommand:   "sysctl vm.swappiness && for f in /proc/[0-9]*/status; do awk '/Name|VmSwap/{printf $2\" \"}END{print \"\"}' \"$f\" 2>/dev/null; done | sort -k2 -rn | head -n 15",
		RollbackHint: "修改 vm.swappiness 前记录当前值；切勿在可用物理内存小于已用 Swap 时直接执行 swapoff -a。",
	},
	"D07": {
		Category:     "磁盘/inode/IO",
		Title:        "磁盘分区容量",
		RiskAnalysis: "磁盘分区爆满将直接导致日志无法写入、数据库事务中断、临时文件创建失败甚至 SSH 登录异常。",
		FixSteps:     "1. 定位高占用分区下的大目录与大文件；2. 检查是否存在已删除但仍被进程占用的句柄（lsof +L1）；3. 归档/清理过期日志并配置 logrotate 周期轮转，必要时在线扩容分区。",
		FixCommand:   "df -hT && du -xh --max-depth=2 /var /tmp /home 2>/dev/null | sort -rh | head -n 20 && lsof +L1 2>/dev/null | head -n 20",
		RollbackHint: "清理正在写入的日志文件建议用 truncate -s 0 <file> 替代 rm，避免空间不释放；清理前先确认是否需归档留存。",
	},
	"D08": {
		Category:     "磁盘/inode/IO",
		Title:        "磁盘 Inode 使用率",
		RiskAnalysis: "即使磁盘容量仍有剩余，Inode 耗尽同样会导致系统报 No space left on device，无法新建文件、会话或定时任务。",
		FixSteps:     "1. 定位小文件数量异常暴增的目录（常见于 /var/spool/postfix、/tmp、应用缓存/session 目录）；2. 批量清理过期临时/队列小文件；3. 为产生小文件的业务配置自动清理策略。",
		FixCommand:   "df -i && find /var /tmp -xdev -type d -exec sh -c 'printf \"%d %s\\n\" \"$(ls -1A \"$1\" 2>/dev/null | wc -l)\" \"$1\"' _ {} \\; 2>/dev/null | sort -rn | head -n 15",
		RollbackHint: "批量删除大量小文件建议分批执行（find ... -delete）并先抽样确认目录归属业务。",
	},
	"D09": {
		Category:     "磁盘/inode/IO",
		Title:        "只读挂载检查",
		RiskAnalysis: "原本可读写的分区意外变为只读（ro）通常是底层文件系统损坏、磁盘坏道或存储链路瞬断触发内核只读保护，会导致业务写入全面失败。",
		FixSteps:     "1. 检查 dmesg/messages 中的 ext4/xfs/SCSI/NVMe I/O 错误日志；2. 确认底层存储/云盘/RAID 健康状态；3. 在维护窗口卸载分区执行 fsck/xfs_repair 修复后重新挂载，必要时更换故障盘。",
		FixCommand:   "mount | grep -E '[(,]ro[,)]' && dmesg -T 2>/dev/null | grep -iE 'error|i/o|remount|xfs|ext4' | tail -n 30",
		RollbackHint: "发现底层存储错误时先备份关键数据，严禁盲目强行 remount rw 掩盖文件系统损坏。",
	},
	"D09B": {
		Category:     "磁盘/inode/IO",
		Title:        "临时目录安全挂载与粘滞位",
		RiskAnalysis: "/tmp、/var/tmp 或 /dev/shm 缺少粘滞位（1777）允许普通用户删改他人临时文件；缺少 nosuid,nodev,noexec 会增加提权与恶意脚本在临时目录直接执行的风险。",
		FixSteps:     "1. 立即为 /tmp、/var/tmp、/dev/shm 补齐粘滞位权限 1777；2. 评估业务是否在 /tmp 执行可执行程序后，在 /etc/fstab 为独立挂载点添加 nosuid,nodev（及视业务情况加 noexec）。",
		FixCommand:   "chmod 1777 /tmp /var/tmp /dev/shm && findmnt /tmp /var/tmp /dev/shm",
		RollbackHint: "若应用（如部分 Java/Python 安装包）需在 /tmp 执行二进制，先不加 noexec 或将其 TMPDIR 指向专用目录；修改 /etc/fstab 前务必备份并用 mount -a 验证。",
	},
	"D10": {
		Category:     "网络/端口",
		Title:        "网卡错包/丢包",
		RiskAnalysis: "网卡 RX/TX 错包或丢包会导致 TCP 重传、接口延迟抖动及集群心跳误判。",
		FixSteps:     "1. 使用 ethtool 检查网卡速率/双工模式与硬件统计；2. 排查环缓冲区（ring buffer）溢出、网线/光模块衰耗或交换机端口协商问题；3. 必要时调大网卡 RX/TX Ring Buffer 或联系网络侧排查链路。",
		FixCommand:   "ip -s link && ethtool -S $(ip route | awk '/default/{print $5; exit}') 2>/dev/null | grep -iE 'err|drop|miss|crc' | head -n 30",
		RollbackHint: "调大 Ring Buffer（ethtool -G）可能导致网卡瞬断 1~2 秒，请在维护窗口操作。",
	},
	"D11": {
		Category:     "网络/端口",
		Title:        "监听端口与连接",
		RiskAnalysis: "监听端口与连接状态基线用于持续感知未授权监听与连接数暴增（如大量 TIME_WAIT/CLOSE_WAIT）。",
		FixSteps:     "1. 定期比对监听端口清单与业务端口矩阵；2. 若 CLOSE_WAIT 持续增长，重点排查应用未正确关闭 Socket 连接。",
		FixCommand:   "ss -tulnp && ss -ant | awk 'NR>1{s[$1]++}END{for(k in s)print k,s[k]}'",
		RollbackHint: "只读核查命令，无业务影响。",
	},
	"D11B": {
		Category:     "网络/端口",
		Title:        "对外暴露高危端口检查",
		RiskAnalysis: "数据库、缓存（Redis/MongoDB/MySQL）、消息队列或 Docker/Kubelet 管理端口监听在 0.0.0.0/:: 会直接暴露在网络中，极易遭受未授权访问、勒索或容器逃逸攻击。",
		FixSteps:     "1. 核查每个高危端口对应进程与业务访问来源；2. 将仅本机访问的服务绑定改为 127.0.0.1 或内网管理 IP；3. 通过主机防火墙（firewalld/ufw）严格限制源 IP 白名单，并启用强认证与 TLS。",
		FixCommand:   "ss -tulnp | grep -E ':(21|23|69|111|135|139|445|1433|1521|2375|3306|3389|5432|5900|6379|9200|11211|27017)\\b'",
		RollbackHint: "调整服务监听地址或防火墙前，务必确认所有上游业务节点与监控探针的访问 IP 已加入白名单。",
	},
	"D12": {
		Category:     "服务/进程",
		Title:        "Systemd 失败服务",
		RiskAnalysis: "存在 failed 状态的 systemd 单元说明相关守护进程或定时任务异常退出，可能导致业务降级、日志中断或备份失败。",
		FixSteps:     "1. 逐个查看失败单元的状态与最近日志；2. 修复配置/依赖/权限故障后重启服务；3. 若为已下线残留单元，执行 disable 并 reset-failed 清理。",
		FixCommand:   "systemctl --failed --no-pager && journalctl -p err -n 40 --no-pager",
		RollbackHint: "仅对确认故障的服务执行 restart，禁止盲目对已刻意停用的业务执行 start。",
	},
	"D13": {
		Category:     "服务/进程",
		Title:        "僵尸进程检查",
		RiskAnalysis: "大量僵尸进程（Z 状态）会持续消耗系统 PID 配额，达到 pid_max 后将导致新进程无法 fork 启动。",
		FixSteps:     "1. 找出僵尸进程对应的父进程（PPID）；2. 向父进程发送 SIGCHLD 或在维护窗口重启未正确 wait 回收子进程的父进程；3. 推动研发修复子进程回收逻辑。",
		FixCommand:   "ps -eo pid,ppid,stat,user,comm | awk '$3 ~ /Z/'",
		RollbackHint: "直接 kill -9 僵尸进程本身无效，处理父进程前需评估父进程所承载业务。",
	},
	"D13B": {
		Category:     "服务/进程",
		Title:        "明文与非必要系统服务",
		RiskAnalysis: "Telnet/rsh/rlogin/tftp/rexec 等明文协议存在凭据明文嗅探风险；avahi/cups/bluetooth/rpcbind 等非必要服务扩大主机受攻击面。",
		FixSteps:     "1. 核实目标服务是否被业务依赖；2. 停止并禁用明文与非必要服务开机自启；3. 彻底卸载不再需要的明文服务端软件包。",
		FixCommand:   "systemctl list-unit-files --state=enabled | grep -iE 'telnet|rsh|rlogin|rexec|tftp|avahi|cups|bluetooth|rpcbind'",
		RollbackHint: "禁用服务前确认无遗留依赖，必要时可通过 systemctl enable --now <service> 恢复。",
	},
	"D14": {
		Category:     "日志",
		Title:        "OOM Killer 事件",
		RiskAnalysis: "内核触发 OOM Killer 表明系统物理内存已被耗尽且核心业务进程曾被强制终止，属于高风险稳定性事件。",
		FixSteps:     "1. 查看 OOM 日志确认被杀进程名、当时内存分布及触发源进程；2. 核查是否存在内存泄漏或并发突发；3. 调整应用内存限制（cgroup/JVM）、合理配置 oom_score_adj 并评估扩容内存。",
		FixCommand:   "dmesg -T 2>/dev/null | grep -iE 'out of memory|killed process' | tail -n 30",
		RollbackHint: "调整内核 vm.overcommit_memory 或容器内存上限前请在测试环境压测验证。",
	},
	"D15": {
		Category:     "日志",
		Title:        "近期系统错误日志",
		RiskAnalysis: "系统错误日志集中出现往往是硬件故障、认证失败、服务崩溃或磁盘/网络异常的早期预警信号。",
		FixSteps:     "1. 按服务单元聚合近期 err 及以上级别日志；2. 识别高频重复报错并定位根因；3. 同步检查 /var/log 目录容量与日志轮转策略。",
		FixCommand:   "journalctl -p err --since '24 hours ago' --no-pager | tail -n 60",
		RollbackHint: "只读排查命令，无业务影响。",
	},
	"D15B": {
		Category:     "日志",
		Title:        "审计与日志守护进程状态",
		RiskAnalysis: "auditd、rsyslog/syslog-ng 或 systemd-journald 未运行会导致安全事件与系统故障无法留痕溯源，既影响故障排障也不满足合规审计要求。",
		FixSteps:     "1. 启动并设置 auditd 与 rsyslog（或 journald 持久化）开机自启；2. 核查 /var/log/journal 与 /var/log/audit 磁盘空间及轮转配置。",
		FixCommand:   "systemctl enable --now auditd rsyslog 2>/dev/null; systemctl status auditd rsyslog systemd-journald --no-pager",
		RollbackHint: "启用 auditd 后关注 /var/log/audit 分区空间，避免日志写满触发停机策略。",
	},
	"D16": {
		Category:     "安全",
		Title:        "登录会话与失败登录",
		RiskAnalysis: "短时间内出现大量登录失败记录通常意味着存在 SSH 暴力破解或凭据撞库攻击。",
		FixSteps:     "1. 汇总失败登录的来源 IP 与目标用户名；2. 通过防火墙/fail2ban 封禁恶意来源 IP，并限定 SSH 仅允许堡垒机网段访问；3. 确认 PAM 登录失败锁定策略（pam_faillock）已生效。",
		FixCommand:   "lastb -n 30 2>/dev/null || grep -i 'Failed password' /var/log/auth.log /var/log/secure 2>/dev/null | tail -n 30",
		RollbackHint: "配置防火墙封禁或 SSH AllowUsers 前保留当前已登录会话，防止误封运维来源 IP。",
	},
	"D16B": {
		Category:     "安全",
		Title:        "特权与空口令账户检查",
		RiskAnalysis: "存在除 root 外的 UID=0 账号或空口令账户属于最高危安全缺陷，攻击者可直接绕过鉴权获取系统最高权限。",
		FixSteps:     "1. 立即锁定空口令及未授权 UID=0 账号；2. 核查该账号历史登录日志与创建来源，排查是否已遭入侵；3. 清理非法账号或修改为普通 UID + 强口令。",
		FixCommand:   "awk -F: '$3==0{print $1}' /etc/passwd && awk -F: '($2==\"\"){print $1}' /etc/shadow",
		RollbackHint: "操作前备份 /etc/passwd 与 /etc/shadow，确认锁定对象非关键业务账号。",
	},
	"D16C": {
		Category:     "安全",
		Title:        "SSH / 防火墙 / 强制访问控制",
		RiskAnalysis: "允许 root 直接 SSH 登录、主机防火墙未启用或 SELinux/AppArmor/KySec 关闭会大幅降低主机纵深防御能力。",
		FixSteps:     "1. 在确认普通运维账户可用后，设置 PermitRootLogin no、PermitEmptyPasswords no 并配置 ClientAliveInterval；2. 按业务端口清单启用 firewalld/ufw；3. 评估并启用 SELinux/AppArmor/KySec 强制访问控制。",
		FixCommand:   "sshd -T 2>/dev/null | grep -iE 'permitrootlogin|permitemptypasswords|clientaliveinterval'",
		RollbackHint: "修改 sshd_config 前备份并用 sshd -t 校验；开启防火墙前务必先放行 SSH 端口及全部业务端口。",
	},
	"D16D": {
		Category:     "安全",
		Title:        "安全补丁更新时效",
		RiskAnalysis: "长期未更新安全补丁会导致已知高危 CVE 漏洞持续暴露在生产主机上。",
		FixSteps:     "1. 检查本地/内网镜像源中可用的安全更新清单；2. 在测试环境验证兼容性后，于维护窗口执行仅安全更新（dnf/yum update --security 或 apt upgrade）；3. 离线环境定期同步官方安全补丁仓并留存台账。",
		FixCommand:   "yum updateinfo list security 2>/dev/null || apt list --upgradable 2>/dev/null | head -n 30",
		RollbackHint: "打补丁前做好虚拟机快照或关键配置/数据备份，便于出现兼容性问题时快速回滚。",
	},
	"D17": {
		Category:     "配置",
		Title:        "时钟同步",
		RiskAnalysis: "主机时钟偏移会导致分布式集群认证失败、证书校验报错、数据库主从异常及安全审计日志时间线错乱。",
		FixSteps:     "1. 确认 /etc/chrony.conf 已配置内网稳定 NTP 时间源；2. 启动并设置 chronyd 开机自启；3. 检查时钟偏差并平滑同步。",
		FixCommand:   "systemctl enable --now chronyd && chronyc tracking && chronyc sources -v",
		RollbackHint: "对数据库节点避免在业务高峰期大幅度跳变时间（makestep），优先使用 slew 平滑校准。",
	},
	"D18": {
		Category:     "配置",
		Title:        "文件句柄限制",
		RiskAnalysis: "ulimit -n（nofile）偏低在高并发场景下会触发 Too many open files 错误，导致连接拒绝或文件打开失败。",
		FixSteps:     "1. 在 /etc/security/limits.d/99-nofile.conf 提升 soft/hard nofile 至 65535；2. 对 systemd 托管的高并发服务同时配置 LimitNOFILE=65535 并重载。",
		FixCommand:   "printf '* soft nofile 65535\\n* hard nofile 65535\\n' > /etc/security/limits.d/99-nofile.conf && ulimit -n",
		RollbackHint: "删除 /etc/security/limits.d/99-nofile.conf 即可恢复默认限制，新会话重新登录后生效。",
	},
	"D18B": {
		Category:     "配置",
		Title:        "关键内核安全参数",
		RiskAnalysis: "SYN Cookie、ASLR、dmesg_restrict、suid_dumpable、ptrace_scope 或 IP 转发等内核参数未加固，易受 SYN Flood、内存利用与信息泄露攻击。",
		FixSteps:     "1. 确认非路由器/K8s/Docker 节点可关闭 ip_forward；2. 在 /etc/sysctl.d/99-supool-sec.conf 统一固化安全内核参数并执行 sysctl --system 生效。",
		FixCommand:   "sysctl net.ipv4.tcp_syncookies kernel.randomize_va_space fs.suid_dumpable kernel.dmesg_restrict kernel.yama.ptrace_scope net.ipv4.ip_forward",
		RollbackHint: "容器/K8s/网关节点必须保留 net.ipv4.ip_forward=1；移除自定义 sysctl 文件后执行 sysctl --system 即可回滚。",
	},
	"D18C": {
		Category:     "配置",
		Title:        "会话超时与默认 umask",
		RiskAnalysis: "未设置 Shell 空闲超时（TMOUT）易造成运维终端离开后被旁路操作；默认 umask 过宽（如 0022）会使新建文件对其他用户可读。",
		FixSteps:     "1. 在 /etc/profile.d/tmout.sh 配置 export TMOUT=600 与 readonly TMOUT；2. 在 /etc/login.defs 与 /etc/profile 中统一设置 UMASK 027，并验证业务脚本不受权限收紧影响。",
		FixCommand:   "printf 'export TMOUT=600\\nreadonly TMOUT\\n' > /etc/profile.d/tmout.sh && chmod 644 /etc/profile.d/tmout.sh",
		RollbackHint: "如长耗时人工脚本需豁免超时，建议改用 tmux/screen 或 nohup；删除 /etc/profile.d/tmout.sh 即可回滚。",
	},
}

var dailyCategoryOrder = []string{
	"系统", "CPU", "内存/Swap", "磁盘/inode/IO", "网络/端口", "服务/进程", "日志", "安全", "配置",
}

// buildOfflineEngineInfo 汇总「数普离线智能运维专家引擎 (offline)」元信息与全部规则
func buildOfflineEngineInfo(includeRules bool) OfflineEngineInfo {
	compDomains := make([]string, 0, len(complianceDomains))
	for _, d := range complianceDomains {
		compDomains = append(compDomains, d.Name)
	}
	info := OfflineEngineInfo{
		Name:            OfflineEngineName,
		Version:         OfflineEngineVersion,
		Mode:            "offline",
		Status:          "就绪（本地零联网运行）",
		Description:     "内置 Linux 日常运维诊断与等保合规双专家知识库，无需联网或外部 API Key；当未配置外部 AI 或外部接口异常时自动无缝兜底。",
		DailyRuleCount:  len(dailyOpsKnowledgeBase),
		CompRuleCount:   len(complianceAdviceMap),
		TotalRuleCount:  len(dailyOpsKnowledgeBase) + len(complianceAdviceMap),
		SupportedOS:     []string{"Ubuntu / Debian / UOS / Deepin", "RHEL / CentOS / Rocky / Alma / Kylin / openEuler / Anolis", "SLES / openSUSE"},
		DailyCategories: dailyCategoryOrder,
		CompDomains:     compDomains,
	}
	if !includeRules {
		return info
	}

	rules := make([]OfflineEngineRule, 0, info.TotalRuleCount)
	// 日常运维规则（按 ID 排序）
	dailyIDs := make([]string, 0, len(dailyOpsKnowledgeBase))
	for id := range dailyOpsKnowledgeBase {
		dailyIDs = append(dailyIDs, id)
	}
	sort.Strings(dailyIDs)
	for _, id := range dailyIDs {
		k := dailyOpsKnowledgeBase[id]
		rules = append(rules, OfflineEngineRule{
			ID:           id,
			Scope:        "daily",
			Category:     k.Category,
			Title:        k.Title,
			RiskAnalysis: k.RiskAnalysis,
			FixSteps:     k.FixSteps,
			FixCommand:   k.FixCommand,
			RollbackHint: k.RollbackHint,
		})
	}
	// 等保合规规则（按编号排序，覆盖 81 项基线）
	compIDs := make([]string, 0, len(complianceAdviceMap))
	for id := range complianceAdviceMap {
		compIDs = append(compIDs, id)
	}
	sort.Slice(compIDs, func(i, j int) bool {
		return compareCheckID(compIDs[i], compIDs[j])
	})
	for _, id := range compIDs {
		dom := domainNameByCheckID(id)
		kb, hasKB := complianceKnowledgeBase[id]
		adv := complianceAdviceMap[id]
		risk := kb.RiskAnalysis
		steps := kb.FixSteps
		cmd := kb.FixCommand
		rb := kb.RollbackHint
		if !hasKB {
			risk = fmt.Sprintf("检查项 %s 属于等保合规「%s」控制域核查基线，不合规将引入对应安全风险。", id, dom)
			steps = "1. 对照当前核查结果确认配置偏离项；2. 按整改建议在测试环境验证后，于维护窗口落实加固；3. 重新执行等保合规检测复核。"
			cmd = adv
			rb = "修改系统配置前备份原文件，确保异常时可快速恢复。"
		}
		if strings.TrimSpace(cmd) == "" {
			cmd = adv
		}
		rules = append(rules, OfflineEngineRule{
			ID:           id,
			Scope:        "compliance",
			Category:     dom,
			Title:        complianceRuleTitle(id, adv),
			RiskAnalysis: risk,
			FixSteps:     steps,
			FixCommand:   cmd,
			RollbackHint: rb,
		})
	}
	info.Rules = rules
	return info
}

func compareCheckID(a, b string) bool {
	pa := strings.Split(a, ".")
	pb := strings.Split(b, ".")
	if len(pa) == 2 && len(pb) == 2 {
		a1, a2 := parseInt(pa[0], 999), parseInt(pa[1], 999)
		b1, b2 := parseInt(pb[0], 999), parseInt(pb[1], 999)
		if a1 != b1 {
			return a1 < b1
		}
		return a2 < b2
	}
	return a < b
}

func domainNameByCheckID(id string) string {
	idx := parseInt(strings.Split(id, ".")[0], 0)
	if idx >= 1 && idx <= len(complianceDomains) {
		return complianceDomains[idx-1].Name
	}
	return "等保合规"
}

func complianceRuleTitle(id, adv string) string {
	r := []rune(strings.TrimSpace(adv))
	if len(r) > 28 {
		return string(r[:28]) + "..."
	}
	if len(r) == 0 {
		return "合规检查项 " + id
	}
	return string(r)
}

func buildDailyOfflineAdviceItem(hostLabel, hostKey string, hr HostResult, c CheckItem) AIAdviceItem {
	priority := "P2 建议"
	if c.Level == "CRIT" {
		priority = "P0 紧急"
	} else if c.Level == "WARN" {
		priority = "P1 重要"
	}
	cat := c.Cat
	if cat == "" {
		cat = "日常巡检"
	}
	kb, ok := dailyOpsKnowledgeBase[c.ID]
	if !ok {
		kb = dailyOpsKnowledge{
			Category:     cat,
			Title:        c.Title,
			RiskAnalysis: fmt.Sprintf("日常巡检项 %s（%s）当前处于 %s 状态，可能影响主机稳定性或业务可用性。", c.ID, c.Title, c.Level),
			FixSteps:     "1. 登录主机结合当前详情定位根因；2. 按建议命令排查并处置；3. 处置完成后复检确认恢复正常。",
			FixCommand:   c.Advice,
			RollbackHint: "变更前备份原始配置并在维护窗口执行。",
		}
	}
	cmd := kb.FixCommand
	if strings.TrimSpace(c.Advice) != "" && strings.TrimSpace(cmd) == "" {
		cmd = c.Advice
	}
	steps := kb.FixSteps
	if strings.TrimSpace(hr.Sys.OS) != "" {
		steps = fmt.Sprintf("【目标系统：%s】\n%s", hr.Sys.OS, steps)
	}
	return AIAdviceItem{
		Priority:      priority,
		Host:          hostLabel,
		HostKey:       hostKey,
		CheckID:       c.ID,
		Domain:        "日常巡检 / " + cat,
		Title:         c.Title,
		Level:         c.Level,
		CurrentDetail: c.Detail,
		RiskAnalysis:  kb.RiskAnalysis,
		FixSteps:      steps,
		FixCommand:    cmd,
		RollbackHint:  kb.RollbackHint,
	}
}

// AIAnalyzeRequest AI 智能分析请求参数（支持按分析类型、主机、项目分类、具体检查项多选）
type AIAnalyzeRequest struct {
	AnalysisType string   `json:"analysis_type"` // compliance（默认） | daily | all
	RunID        string   `json:"run_id"`
	DailyRunID   string   `json:"daily_run_id"`
	CompRunID    string   `json:"comp_run_id"`
	HostKey      string   `json:"host_key"`
	Domain       string   `json:"domain"`
	CheckID      string   `json:"check_id"`
	Categories   []string `json:"categories"`
	CheckIDs     []string `json:"check_ids"`
	Mode         string   `json:"mode"` // auto | llm | offline
}

// generateOfflineOpsReview 使用「数普离线智能运维专家引擎 (offline)」按所选项目生成分析报告
func generateOfflineOpsReview(analysisType string, dailyRun, compRun *RunRecord, req AIAnalyzeRequest) AIComplianceReview {
	start := time.Now()
	if analysisType == "" {
		analysisType = "compliance"
	}

	catSet := map[string]bool{}
	for _, c := range req.Categories {
		if t := strings.TrimSpace(c); t != "" {
			catSet[t] = true
		}
	}
	if t := strings.TrimSpace(req.Domain); t != "" {
		catSet[t] = true
	}
	chkSet := map[string]bool{}
	for _, id := range req.CheckIDs {
		if t := strings.TrimSpace(id); t != "" {
			chkSet[t] = true
		}
	}
	if t := strings.TrimSpace(req.CheckID); t != "" {
		chkSet[t] = true
	}
	hostFilter := strings.TrimSpace(req.HostKey)

	var items []AIAdviceItem
	hostSeen := map[string]bool{}
	critCnt, warnCnt, okCnt, manualCnt, naCnt, nopermCnt := 0, 0, 0, 0, 0, 0
	areaBad := map[string]int{}

	matchHost := func(hr HostResult) bool {
		if hostFilter == "" {
			return true
		}
		return hr.Key == hostFilter || hr.HostID == hostFilter || hr.Name == hostFilter || hr.IP == hostFilter
	}

	// 1. 分析日常巡检项目
	if (analysisType == "daily" || analysisType == "all") && dailyRun != nil {
		for _, hr := range dailyRun.Results {
			if !matchHost(hr) {
				continue
			}
			hostSeen[hr.Key] = true
			hostLabel := hr.Name
			if hr.IP != "" {
				hostLabel = fmt.Sprintf("%s (%s)", hr.Name, hr.IP)
			}
			for _, c := range hr.Checks {
				if len(catSet) > 0 && !catSet[c.Cat] && !catSet["daily:"+c.Cat] {
					continue
				}
				if len(chkSet) > 0 && !chkSet[c.ID] {
					continue
				}
				switch c.Level {
				case "OK":
					okCnt++
				case "CRIT":
					critCnt++
					areaBad["日常/"+c.Cat]++
					items = append(items, buildDailyOfflineAdviceItem(hostLabel, hr.Key, hr, c))
				case "WARN":
					warnCnt++
					areaBad["日常/"+c.Cat]++
					items = append(items, buildDailyOfflineAdviceItem(hostLabel, hr.Key, hr, c))
				}
			}
		}
	}

	// 2. 分析等保合规项目
	if (analysisType == "compliance" || analysisType == "all") && compRun != nil {
		for _, hr := range compRun.Results {
			if !matchHost(hr) {
				continue
			}
			hostSeen[hr.Key] = true
			hostLabel := hr.Name
			if hr.IP != "" {
				hostLabel = fmt.Sprintf("%s (%s)", hr.Name, hr.IP)
			}
			for _, c := range hr.Checks {
				dom := c.Domain
				if dom == "" {
					dom = c.Cat
				}
				if len(catSet) > 0 && !catSet[dom] && !catSet["comp:"+dom] {
					continue
				}
				if len(chkSet) > 0 && !chkSet[c.ID] {
					continue
				}
				switch c.Level {
				case "OK":
					okCnt++
				case "CRIT":
					critCnt++
					areaBad[dom]++
					items = append(items, buildOfflineAdviceItem(hostLabel, hr.Key, c))
				case "WARN":
					warnCnt++
					areaBad[dom]++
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

	typeLabel := analysisTypeLabel(analysisType)

	scopeParts := []string{typeLabel}
	if hostFilter != "" {
		scopeParts = append(scopeParts, "主机="+hostFilter)
	} else {
		scopeParts = append(scopeParts, fmt.Sprintf("全部受检主机(%d台)", len(hostSeen)))
	}
	if len(catSet) > 0 {
		cats := make([]string, 0, len(catSet))
		for k := range catSet {
			cats = append(cats, strings.TrimPrefix(strings.TrimPrefix(k, "daily:"), "comp:"))
		}
		sort.Strings(cats)
		if len(cats) <= 4 {
			scopeParts = append(scopeParts, "项目="+strings.Join(cats, "、"))
		} else {
			scopeParts = append(scopeParts, fmt.Sprintf("已选项目=%d类", len(cats)))
		}
	}
	if len(chkSet) > 0 {
		ids := make([]string, 0, len(chkSet))
		for k := range chkSet {
			ids = append(ids, k)
		}
		sort.Strings(ids)
		if len(ids) <= 5 {
			scopeParts = append(scopeParts, "检查项="+strings.Join(ids, ","))
		} else {
			scopeParts = append(scopeParts, fmt.Sprintf("已选检查项=%d项", len(ids)))
		}
	}

	runID := ""
	if analysisType == "daily" && dailyRun != nil {
		runID = dailyRun.ID
	} else if compRun != nil {
		runID = compRun.ID
	} else if dailyRun != nil {
		runID = dailyRun.ID
	}

	extraStats := ""
	if manualCnt > 0 || nopermCnt > 0 || naCnt > 0 {
		extraStats = fmt.Sprintf("（另有待人工确认 %d 项、不适用 %d 项、无法检测 %d 项）", manualCnt, naCnt, nopermCnt)
	}

	var summary string
	if critCnt == 0 && warnCnt == 0 {
		summary = fmt.Sprintf("本次「%s」共评估 %d 台主机、%d 项已选指标，均状态正常/合规%s。建议保持周期性巡检与变更复核。",
			typeLabel, len(hostSeen), okCnt, extraStats)
	} else {
		topAreas := make([]string, 0, len(areaBad))
		for k, cnt := range areaBad {
			topAreas = append(topAreas, fmt.Sprintf("%s(%d项)", k, cnt))
		}
		sort.Strings(topAreas)
		summary = fmt.Sprintf("本次「%s」共评估 %d 台主机，在所选项目中发现高危/严重（CRIT）%d 项、警告/部分合规（WARN）%d 项、正常/合规 %d 项%s；主要薄弱项集中在：%s。建议按 P0→P1→P2 优先级在维护窗口先备份配置、再逐步处置并复检。",
			typeLabel, len(hostSeen), critCnt, warnCnt, okCnt, extraStats, strings.Join(topAreas, "、"))
	}

	rec := AIComplianceReview{
		ID:           newAIBatchID(),
		CreatedAt:    time.Now().Format("2006-01-02 15:04:05"),
		RunID:        runID,
		Scope:        strings.Join(scopeParts, " · "),
		HostFilter:   hostFilter,
		DomainFilter: strings.TrimSpace(req.Domain),
		Mode:         "offline",
		Model:        OfflineEngineName,
		RiskLevel:    riskLevel,
		Summary:      summary,
		Items:        items,
		DurationMs:   time.Since(start).Milliseconds(),
	}
	rec.Markdown = buildOpsReviewMarkdown(rec, typeLabel)
	return rec
}

func buildOpsReviewMarkdown(rec AIComplianceReview, typeLabel string) string {
	var b strings.Builder
	b.WriteString("# AI 智能运维与等保合规分析报告\n\n")
	b.WriteString(fmt.Sprintf("- **报告编号**：%s\n", rec.ID))
	b.WriteString(fmt.Sprintf("- **分析类型**：%s\n", typeLabel))
	b.WriteString(fmt.Sprintf("- **评估时间**：%s\n", rec.CreatedAt))
	b.WriteString(fmt.Sprintf("- **分析引擎**：%s（%s）\n", rec.Model, rec.Mode))
	b.WriteString(fmt.Sprintf("- **评估范围**：%s\n", rec.Scope))
	b.WriteString(fmt.Sprintf("- **综合风险评级**：%s\n\n", rec.RiskLevel))
	b.WriteString("## 一、总体评估结论\n\n")
	b.WriteString(rec.Summary + "\n\n")
	if len(rec.Items) == 0 {
		b.WriteString("## 二、逐项修改与处置意见\n\n所选项目范围内未发现异常或不合规项，系统运行与基线状态良好。\n")
		return b.String()
	}
	b.WriteString("## 二、优先处置与修改意见\n\n")
	for i, it := range rec.Items {
		b.WriteString(fmt.Sprintf("### %d. [%s] %s · %s (%s / %s)\n\n", i+1, it.Priority, it.CheckID, it.Title, it.Host, it.Domain))
		b.WriteString(fmt.Sprintf("- **当前核查结果**：`%s`\n", it.CurrentDetail))
		b.WriteString(fmt.Sprintf("- **风险/根因分析**：%s\n", it.RiskAnalysis))
		b.WriteString(fmt.Sprintf("- **分步修改意见**：%s\n", it.FixSteps))
		if strings.TrimSpace(it.FixCommand) != "" {
			b.WriteString(fmt.Sprintf("- **参考处置/加固命令**：\n```bash\n%s\n```\n", it.FixCommand))
		}
		if strings.TrimSpace(it.RollbackHint) != "" {
			b.WriteString(fmt.Sprintf("- **回滚与注意事项**：%s\n", it.RollbackHint))
		}
		b.WriteString("\n")
	}
	return b.String()
}

func buildLLMOpsPrompt(base AIComplianceReview, analysisType, extraPrompt string) (string, string) {
	systemPrompt := `你是资深 Linux 运维架构师与等保合规专家。
请针对用户选择的巡检/合规异常项目清单，给出简洁、专业、可直接落地的总体诊断结论与逐项修改意见。
输出要求：
1. 先给出总体风险与稳定性评估结论（指出最紧迫的 2~3 个问题与处置顺序）；
2. 按优先级逐项给出：根因/风险分析、分步修改意见、可直接执行的 Linux 排查/加固命令、验证方式与回滚方案；
3. 使用清晰的中文 Markdown 格式输出，命令放于 bash 代码块中。`
	if strings.TrimSpace(extraPrompt) != "" {
		systemPrompt += "\n补充要求：" + strings.TrimSpace(extraPrompt)
	}
	var user bytes.Buffer
	user.WriteString(fmt.Sprintf("分析类型：%s\n报告编号：%s\n评估范围：%s\n初步统计：%s\n\n以下是本次所选项目检出的异常/不合规清单：\n",
		analysisType, base.ID, base.Scope, base.Summary))
	limit := len(base.Items)
	if limit > 40 {
		limit = 40
	}
	for i := 0; i < limit; i++ {
		it := base.Items[i]
		user.WriteString(fmt.Sprintf("%d. 主机=%s | 编号=%s | 分类/控制域=%s | 检查项=%s | 级别=%s | 当前结果=%s | 离线引擎建议=%s\n",
			i+1, it.Host, it.CheckID, it.Domain, it.Title, it.Level, it.CurrentDetail, it.FixCommand))
	}
	if len(base.Items) > limit {
		user.WriteString(fmt.Sprintf("\n（其余 %d 项已省略，请针对共性问题一并给出批量整改建议）\n", len(base.Items)-limit))
	}
	return systemPrompt, user.String()
}

// handleOfflineEngineInfo 返回「数普离线智能运维专家引擎 (offline)」元信息与完整规则库
func (srv *Server) handleOfflineEngineInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	info := buildOfflineEngineInfo(true)
	aiCfg := srv.store.GetAIConfig()
	extReady := aiCfg.Enabled && strings.TrimSpace(aiCfg.BaseURL) != "" && strings.TrimSpace(aiCfg.Model) != ""
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                 true,
		"engine":             info,
		"external_ai_ready":  extReady,
		"external_ai_model":  aiCfg.Model,
		"fallback_guarantee": true,
	})
}

// handleAIAnalyze 统一 AI 分析入口（兼容 /api/ai/compliance 与 /api/ai/analyze）：
// 支持用户选择分析类型（等保合规 / 日常巡检 / 综合）、多选项目分类与具体检查项；
// 当未配置外部 AI 或外部 AI 不可用时，自动由「数普离线智能运维专家引擎 (offline)」兜底。
func (srv *Server) handleAIAnalyze(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req AIAnalyzeRequest
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req)
	if req.Mode == "" {
		req.Mode = "auto"
	}
	if req.AnalysisType == "" {
		req.AnalysisType = "compliance"
	}

	var dailyRun, compRun *RunRecord
	runs, _ := srv.store.ListRuns(60)
	findRun := func(id, wantType string) *RunRecord {
		if id != "" {
			if rec, err := srv.store.GetRun(id); err == nil && rec.ID != "" {
				if wantType == "" || rec.TaskType == wantType || (wantType == "daily" && rec.TaskType != "compliance") {
					cp := rec
					return &cp
				}
			}
		}
		for i := range runs {
			isComp := runs[i].TaskType == "compliance"
			if (wantType == "compliance" && isComp) || (wantType == "daily" && !isComp) {
				cp := runs[i]
				return &cp
			}
		}
		return nil
	}

	if req.AnalysisType == "daily" || req.AnalysisType == "all" {
		id := req.DailyRunID
		if id == "" && req.AnalysisType == "daily" {
			id = req.RunID
		}
		dailyRun = findRun(id, "daily")
	}
	if req.AnalysisType == "compliance" || req.AnalysisType == "all" {
		id := req.CompRunID
		if id == "" && req.AnalysisType == "compliance" {
			id = req.RunID
		}
		compRun = findRun(id, "compliance")
	}

	if req.AnalysisType == "daily" && dailyRun == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "尚无日常巡检记录，请先执行一次「一键日常巡检」"})
		return
	}
	if req.AnalysisType == "compliance" && compRun == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "尚无等保合规检测记录，请先执行一次「一键合规检测」"})
		return
	}
	if req.AnalysisType == "all" && dailyRun == nil && compRun == nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": "尚无巡检或合规检测记录，请先执行日常巡检或一键合规检测"})
		return
	}

	start := time.Now()
	review := generateOfflineOpsReview(req.AnalysisType, dailyRun, compRun, req)

	aiCfg := srv.store.GetAIConfig()
	hasExternalAI := aiCfg.Enabled && strings.TrimSpace(aiCfg.BaseURL) != "" && strings.TrimSpace(aiCfg.Model) != ""
	usedFallback := false
	fallbackReason := ""

	tryLLM := false
	switch req.Mode {
	case "offline":
		tryLLM = false
	case "llm":
		if hasExternalAI {
			tryLLM = true
		} else {
			// 无外部 AI 配置时，自动由数普离线智能运维专家引擎兜底
			usedFallback = true
			fallbackReason = "未配置或未启用外部 AI 大模型，已自动使用「" + OfflineEngineName + "」兜底分析"
		}
	default: // auto
		if hasExternalAI {
			tryLLM = true
		} else {
			usedFallback = true
			fallbackReason = "未启用外部 AI 大模型，已自动使用「" + OfflineEngineName + "」兜底分析"
		}
	}

	if tryLLM {
		sysPrompt, userPrompt := buildLLMOpsPrompt(review, req.AnalysisType, aiCfg.ExtraPrompt)
		md, err := callOpenAICompatible(r.Context(), aiCfg, sysPrompt, userPrompt)
		if err != nil {
			// 外部 AI 调用失败时，同样由「数普离线智能运维专家引擎 (offline)」无缝兜底
			usedFallback = true
			fallbackReason = "外部 AI 调用失败（" + err.Error() + "），已自动降级为「" + OfflineEngineName + "」兜底"
			review.Summary += "（" + fallbackReason + "）"
			review.Markdown = buildOpsReviewMarkdown(review, analysisTypeLabel(req.AnalysisType))
		} else {
			review.Mode = "llm"
			review.Model = aiCfg.Model
			review.Markdown = md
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
	} else if usedFallback {
		review.Summary += "（" + fallbackReason + "）"
		review.Markdown = buildOpsReviewMarkdown(review, analysisTypeLabel(req.AnalysisType))
	}

	review.DurationMs = time.Since(start).Milliseconds()
	_ = srv.store.SaveAIReview(review)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                    true,
		"review":                review,
		"used_offline_fallback": usedFallback,
		"fallback_reason":       fallbackReason,
	})
}

func analysisTypeLabel(t string) string {
	switch t {
	case "daily":
		return "日常运维巡检"
	case "all":
		return "综合分析（日常巡检+等保合规）"
	default:
		return "等保合规"
	}
}
