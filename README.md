# AIOps（智能运维双软件套件）

本仓库包含两套可独立编译与部署的离线运维软件，均基于 **Go + Wails v2 + SQLite** 构建：

1. **根目录 · 智能巡检服务软件（`aiOps.exe`）**：Linux 日常运维巡检、等保三级合规评估、在线安全加固，以及 **AI 一键合规评估及修改意见**（兼容 OpenAI / Ollama / vLLM / DeepSeek，内置离线等保三级专家引擎）。
2. **`rsyslogs/` · 智能日志服务软件（`aiLogs.exe`）**：从主项目分离出的独立日志软件，内置本地 **514 端口 UDP/TCP Rsyslog 接收服务**、远端 Linux 主机 rsyslog 采集与转发下发、SQLite + 本地按日 `.log` 归档保存，以及 **AI 一键所选日志分析**。详见 [rsyslogs/README.md](rsyslogs/README.md)。

## 智能巡检服务软件核心功能

- **日常运维巡检**：通过 SSH 并发采集 Linux 主机系统信息、CPU、内存、磁盘/IO、网络、进程服务、日志及安全基础状态，支持自定义告警阈值与资源趋势查看。
- **等保三级合规检测与在线加固**：内置身份鉴别、访问控制、安全审计、入侵防范、集中管控等合规检查项，支持一键检测、基线对比、在线安全加固与整改工单跟踪。
- **AI 一键合规评估及修改意见**：基于最新等保三级合规检测结果，一键输出总体风险评级、薄弱控制域分析、按 P0/P1/P2 排序的逐项修改意见、参考加固命令与回滚方案；支持配置内网/在线 OpenAI 兼容大模型（API Key 经 AES-256-GCM 加密存储），未配置大模型时自动使用内置离线等保三级专家引擎。
- **主机与凭据管理**：支持分组管理、跳板机（Jump Host）、CSV 批量导入；密码及私钥凭据使用 AES-256-GCM 加密后存储于本地 SQLite 数据库。
- **定时任务与报告导出**：支持按间隔或每日定时自动巡检，结果可导出为完整 HTML/CSV/Markdown 报告，支持数据库一键备份。
- **Windows 原生体验**：内置系统托盘驻留、开机静默自启动（HKCU Run 注册表）、单实例锁，以及离线 WebView2 Runtime 自动检测与本地安装包引导。

## 目录结构

```text
.
├── main.go                    # 智能巡检后端（SSH 采集、合规评估、在线加固、SQLite、Wails 绑定）
├── ai_compliance.go           # AI 一键合规评估及修改意见（大模型客户端 + 离线等保三级专家引擎）
├── autostart_windows.go       # Windows 开机自启动实现
├── tray_windows.go            # Windows 原生系统托盘与通知实现
├── webview2_windows.go        # 离线 WebView2 Runtime 检测与安装引导
├── *_other.go                 # 非 Windows 平台占位实现
├── frontend/dist/             # 智能巡检内嵌前端单页应用
├── build/                     # 应用图标与 Windows Manifest
├── wails.json                 # 智能巡检 Wails v2 项目配置
├── build_windows.bat          # 智能巡检 Windows 一键编译脚本（输出 aiOps.exe）
└── rsyslogs/                  # 独立智能日志服务软件（514 Rsyslog 服务 + 远端采集 + 日志保存 + AI 所选日志分析，输出 aiLogs.exe）
```

## 构建与运行

### 环境要求

- Go 1.24+（当前 `go.mod` 使用 Go 1.26.0）
- [Wails v2 CLI](https://wails.io/docs/gettingstarted/installation)
- Windows 10/11（运行需 Microsoft Edge WebView2 Runtime，支持离线部署）

### Windows 编译

直接运行根目录构建脚本：

```bat
build_windows.bat
```

或手动执行：

```bash
go mod tidy
set CGO_ENABLED=0
wails build -clean -platform windows/amd64 -ldflags "-s -w"
```

编译产物位于 `build\bin\aiOps.exe`。

### 启动参数与环境变量

```bash
aiOps.exe [-db <path>] [-minimized] [-webview2-path <dir>]
```

- `-db`：指定 SQLite 数据库文件路径（默认保存在程序同目录 `shaofeng.db`）。
- `-minimized`：启动时隐藏主窗口并静默驻留系统托盘。
- `-webview2-path`：指定本地免安装 WebView2 Fixed Version 运行库目录。
- `SHAOFENG_KEY`（环境变量，可选）：指定 64 位 hex 字符串（32 字节）作为凭据加密主密钥；未设置时自动在数据库同目录生成 `shaofeng.key`。

### 离线环境部署 WebView2

若目标 Windows 主机未预装 WebView2 Runtime 且无法联网，可任选以下方式：

1. 将微软官方独立离线安装包 `MicrosoftEdgeWebView2RuntimeInstallerX64.exe` 置于 `shaofeng.exe` 同目录，程序启动时将自动检测并引导安装。
2. 将官方 Fixed Version 离线包解压至 `shaofeng.exe` 同目录的 `WebView2Runtime` 文件夹中，即可免安装直接运行。

## 安全提示

- 请勿将运行生成的 `shaofeng.db`、`shaofeng.key` 或导出的敏感巡检报告提交至公开代码仓库。
- 预编译的二进制可执行文件建议通过 **GitHub Releases** 分发，而非直接提交至 Git 分支。

## License

本项目基于 [MIT License](LICENSE) 开源。
