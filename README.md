# 数普智能巡检服务（SUPOOL Ai_Ops）

基于 **Go + Wails v2 + SQLite** 构建的离线 Linux 智能运维巡检与等保合规桌面工具，面向内网及离线运维场景，免 Agent 通过 SSH 并发采集多发行版 Linux 主机状态，集成了 **Linux 日常运维巡检（9 大类 28 项）**、**等保合规评估（9 大控制域 81 项）**、**部分在线安全加固**、**AI 智能分析与意见（支持自由选项目 + 无外部 AI 自动离线兜底）** 以及 **「数普离线智能运维专家引擎 (offline)」（109 条内置专家规则）**。

---

## 核心功能

### 1. 日常巡检
- **多发行版免 Agent 并发采集**：兼容 RHEL / CentOS / Rocky / Alma / Ubuntu / Debian / openSUSE / SLES / 麒麟（Kylin）/ 统信 UOS / openEuler / Anolis 等主流与国产 Linux，支持跳板机（Jump Host）及无命令自动降级读取。
- **9 大类 28 项深度巡检（`D01`–`D18C`）**：
  - 系统信息、OS 维保周期（EOL）与内核重启一致性
  - CPU 使用率、系统负载、IO Wait、内存与 Swap 水位
  - 磁盘分区容量、Inode、只读挂载及 `/tmp`、`/var/tmp`、`/dev/shm` 粘滞位与挂载安全
  - 网卡错包/丢包、监听端口与 **26 个高危对外暴露端口**核查
  - Systemd 失败服务、僵尸进程、明文与非必要系统服务
  - OOM Killer 事件、系统错误日志、审计与日志守护进程状态
  - 登录失败/爆破、UID=0 及空口令特权账户、SSH/防火墙/强制访问控制（SELinux/AppArmor/KySec）、安全补丁时效
  - NTP 时间同步、文件句柄、内核安全参数（sysctl）与会话超时（TMOUT/UMASK）
- **日常概览与资源趋势**：展示健康度/覆盖率/在线率/待处理风险、风险分布与五维日常校验、独立双排「主机机架」卡片（默认最多展示 4 台，可点击「查看汇总 ›」查看全部主机与单机档案）、最近告警前 5 条、可按分组/主机/IP/级别筛选的巡检明细以及历史资源趋势。

### 2. 等保合规与安全加固
- **9 大控制域 81 项只读核查**：内嵌跨发行版 POSIX sh 合规检测脚本（`scripts/linux_compliance_check.sh`），覆盖身份鉴别、访问控制、安全审计、入侵防范、恶意代码防范、系统与内核安全、补丁与软件管理、数据安全与备份恢复、特权账号与运维安全，精准区分「合规 / 部分合规 / 不合规 / 待人工确认 / 不适用 / 无法检测」。
- **安全加固与整改闭环**：支持部分风险项在线一键安全加固、人工登记整改、整改工单跟踪与历史基线对比；每条待加固项均支持 **「AI 生成修改意见」**（定向结合当前主机 OS 家族与当前检查项输出分步方案、验证命令与回滚建议）。

### 3. 智能分析与数普离线专家引擎 (offline)
- **AI 智能分析与意见**：
  - 支持自由选择分析类型（**等保合规** / **日常运维巡检** / **综合分析**）、目标主机、多选项目分类与精确勾选具体异常/不合规检查项。
  - 兼容 OpenAI / Ollama / vLLM / DeepSeek 等外部 OpenAI 兼容接口（API Key 经 AES-256-GCM 加密存储）。
  - **无外部 AI 自动离线兜底**：当未配置/未启用外部大模型，或外部接口调用超时/失败时，自动无缝切换由 **「数普离线智能运维专家引擎 (offline)」** 兜底分析，保障离线内网随时可用。
  - **全量 AI 意见归档**：所有批量 AI 分析与单条安全加固 AI 意见统一按 `AI_YYYYMMDDHHMMSS_4位随机字母` 编号持久化至 SQLite，并支持与合规报告自动关联、独立导出 Word 与完整打印。
- **数普离线智能运维专家引擎 (offline)**：
  - 独立功能模块，零联网依赖、毫秒级响应，内置 **109 条** Linux 运维与等保合规专家知识规则（日常运维 28 项 + 等保合规 81 项），适配 Debian/Ubuntu、RHEL/国产 RPM 与 SUSE 三大 OS 家族，支持按范围/分类/关键词检索知识库及一键发起离线智能分析。

### 4. 作业、报告与通知中心
- **定时任务**：支持按间隔（分钟）或每日固定时间自动并发执行日常巡检或等保合规检测，支持立即触发、单独启停与全部暂停。
- **历史报告与原生导出/打印**：
  - 巡检与合规批次按 `YYYYMMDDHHMMSS_4位随机字母` 命名，AI 意见报告按 `AI_YYYYMMDDHHMMSS_4位随机字母` 命名。
  - 所有总览报告、单机/汇总详情弹窗及 AI 意见报告均支持原生 **导出 Word（`.docx`）** 与 **完整内容打印**（等保合规报告自动附带「关联 AI 修改意见汇总」）。
- **通知中心**：
  - 全局替代浏览器原生弹窗，右侧悬浮通知自动 60 秒消失或支持手动点击「确认」立即关闭，全部通知持久化保存于本地 SQLite。
  - 支持按级别/状态/来源模块/关键词检索历史通知；「完整通知内容」的条目后提供 **「详细内容」** 按钮，可一键展开对应巡检/合规批次主机汇总与检查项明细或 AI 意见报告详情。

### 5. 主机管理、系统设置与 Windows 原生体验
- **主机与凭据管理**：默认非 root 运维账号 `sysadmin`，支持密码、私钥文件、私钥文本（含本地文件读取按钮）、跳板机与 CSV 批量导入；所有密码、私钥与 AI API Key 均采用 **AES-256-GCM** 加密存储。
- **数据归档与备份**：系统设置支持一键将全量日常巡检、等保合规、整改工单与 AI 意见数据导出为结构化 **JSON**（不含敏感凭据），并支持 SQLite 数据库一键备份。
- **Windows 桌面特性**：支持单实例锁、系统托盘驻留、开机静默自启动（HKCU Run 注册表）以及离线 WebView2 Runtime 自动检测与本地安装引导。

---

## 目录结构

```text
.
├── main.go                           # 后端核心（SSH 并发采集、日常 28 项评估、在线加固、定时任务、SQLite、HTTP/Wails 绑定）
├── compliance_gb22239.go             # 等保合规脚本内嵌、远程执行与 9 大控制域 81 项结果解析
├── offline_ops_engine.go             # 「数普离线智能运维专家引擎 (offline)」（109 条规则库、可选项目分析、自动离线兜底）
├── ai_compliance.go                  # 外部大模型客户端（OpenAI 兼容）、单条 OS 适配加固建议与 AI 历史持久化
├── export_word.go                    # 原生 Word (.docx) 报告生成（日常/合规/详情弹窗/AI 意见）与全量数据 JSON 导出
├── notifications.go                  # 通知中心持久化存储与 HTTP API（自动 60 秒消失策略、确认/删除/清空）
├── ai_compliance_test.go             # 单元测试（合规解析、日常评估、Word/JSON 导出、通知中心、离线引擎与 AI 兜底等）
├── autostart_windows.go              # Windows 开机自启动实现
├── tray_windows.go                   # Windows 原生系统托盘与气泡通知
├── webview2_windows.go               # Windows 离线 WebView2 Runtime 检测与安装引导
├── *_other.go                        # 非 Windows 平台构建占位实现
├── scripts/
│   └── linux_compliance_check.sh     # 跨发行版 POSIX sh 只读等保合规检测脚本（81 项）
├── frontend/dist/
│   └── index.html                    # 内嵌前端单页应用（5 大导航模块、打印样式、通知与详情弹窗）
├── build/
│   ├── appicon.ico / appicon.png     # 应用图标资源
│   └── supool.manifest               # Windows DPI 与权限清单
├── .github/workflows/
│   └── release.yml                   # GitHub Actions 发布工作流（自动编译并上传未压缩 Windows amd64 .exe 至 Release）
├── versioninfo.json                  # Windows 可执行文件版本与图标元数据
├── resource_windows_amd64.syso       # Windows amd64 资源文件（图标/清单/版本信息）
├── resource_windows_arm64.syso       # Windows arm64 资源文件
├── wails.json                        # Wails v2 项目配置
└── build_windows.bat                 # Windows 本地一键构建脚本
```

---

## 核心内置 HTTP API

桌面应用通过本地 HTTP/Wails 桥接为前端提供接口，主要端点如下：

| 分类 | 端点 | 说明 |
| :--- | :--- | :--- |
| 状态与主机 | `GET /api/state` · `/api/hosts` · `/api/hosts/test` · `/api/hosts/import` | 全局状态拉取、主机增删改查、SSH 连通测试与 CSV 导入 |
| 巡检与基线 | `POST /api/run` · `GET /api/run/detail` · `DELETE /api/run/delete` · `/api/baseline` · `/api/trend` | 触发日常巡检/等保合规检测、批次明细、基线对比与资源趋势 |
| 加固与工单 | `POST /api/harden/apply` · `/api/tickets` | 在线安全加固执行与整改工单管理 |
| AI 与离线引擎 | `/api/ai/config` · `/api/ai/test` · `/api/ai/analyze` · `/api/ai/harden-advice` · `/api/ai/reviews` · `/api/offline-engine/info` | AI 配置、可选项目分析与离线兜底、单条加固建议、离线规则库查询 |
| 通知中心 | `/api/notifications` · `/api/notifications/ack` | 历史通知查询/新增/删除/清空与单条/批量确认 |
| 定时与导出 | `/api/schedules` · `/api/report/word` · `/api/report/print-html` · `/api/export/detail-word` · `/api/export/ai-word` · `/api/data/export-json` · `/api/db/backup` | 定时任务管理、Word 报告导出、完整打印视图、全量 JSON 导出与数据库备份 |

---

## 下载与构建

### 直接下载正式版（推荐）

前往项目的 **[GitHub Releases](https://github.com/shaofeng-zhang/Ai_Ops/releases)** 页面，在对应版本的 **Assets** 中直接下载未压缩的可执行文件：

- `Supool-AiOps-windows-amd64.exe`（Release 显示标签：`数普智能巡检服务-windows-amd64.exe`，下载即可运行）
- `SHA256SUMS.txt`（文件完整性校验值）

### 本地从源码构建

#### 环境要求
- Go `1.26.0`（见 [go.mod](go.mod)，纯 Go 依赖无需 CGO）
- Windows 编译桌面版可选安装 [Wails v2 CLI](https://wails.io/docs/gettingstarted/installation)
- 运行环境：Windows 10 / 11（依赖 Microsoft Edge WebView2 Runtime，支持离线部署）

#### 方式一：Windows 本地构建

```bat
build_windows.bat
```

#### 方式二：跨平台命令行编译（Linux / macOS / Windows，纯 Go 无需 CGO）

```bash
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -tags "desktop,production" -ldflags "-w -s -H windowsgui" \
  -o "Supool-AiOps-windows-amd64.exe" .
```

#### 运行单元测试与静态检查

```bash
go test -v ./... && go vet ./...
```

### 自动发布流程

仓库已配置 [.github/workflows/release.yml](.github/workflows/release.yml)：每次在 GitHub 发布新版本 Release（或手动触发 `workflow_dispatch`）时，GitHub Actions 将自动交叉编译未压缩的 `Supool-AiOps-windows-amd64.exe` 与 `SHA256SUMS.txt` 并上传至对应 Release 附件，源码仓库本身不再存放二进制产物目录。

---

## 启动参数与环境变量

```bash
Supool-AiOps-windows-amd64.exe [-db <path>] [-minimized] [-webview2-path <dir>]
```

- `-db`：指定 SQLite 数据库文件路径（默认保存于程序同目录 `supool.db`，自动兼容旧版 `shaofeng.db`）。
- `-minimized`：启动时隐藏主窗口并静默驻留系统托盘（供开机自启动使用）。
- `-webview2-path`：指定本地免安装 WebView2 Fixed Version 运行库目录。
- `SUPOOL_KEY`（环境变量，可选，兼容旧版 `SHAOFENG_KEY`）：指定 64 位 hex 字符串（32 字节）作为 AES-256-GCM 凭据加密主密钥；未设置时自动在数据库同目录生成 `supool.key`。

### 离线环境部署 WebView2

若目标 Windows 主机未预装 WebView2 Runtime 且无法联网，可任选以下方式之一：

1. 将微软官方独立离线安装包 `MicrosoftEdgeWebView2RuntimeInstallerX64.exe` 置于可执行文件同目录，程序启动时自动检测并引导安装。
2. 将官方 Fixed Version 离线包解压至可执行文件同目录的 `WebView2Runtime` 文件夹中，或通过 `-webview2-path` 指定目录，即可免安装直接运行。

---

## 安全提示

- 运行期生成的 `supool.db`、`supool.key` 及导出的巡检/合规报告含运维资产信息，请妥善保管，切勿提交至公开代码仓库（已在 `.gitignore` 中默认忽略）。
- 在线安全加固会修改目标 Linux 系统配置文件，建议先通过「AI 生成修改意见」核对当前 OS 适配命令与回滚步骤，并在维护窗口内执行。

---

## License

本项目基于 [MIT License](LICENSE) 开源。
