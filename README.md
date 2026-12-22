# AIOps (shaofeng)

基于 **Go + Wails v2 + SQLite** 构建的离线 Linux 服务器日常巡检与等保三级合规桌面工具，面向内网/隔离环境设计，单文件部署即可运行。

## 核心功能

- **日常运维巡检**：通过 SSH 并发采集 Linux 主机系统信息、CPU、内存、磁盘/IO、网络、进程服务、日志及安全基础状态，支持自定义告警阈值与资源趋势查看。
- **等保三级合规检测**：内置身份鉴别、访问控制、安全审计、入侵防范等合规检查项，支持一键检测、基线对比、在线安全加固与整改工单跟踪。
- **主机与凭据管理**：支持分组管理、跳板机（Jump Host）、CSV 批量导入；密码及私钥凭据使用 AES-256-GCM 加密后存储于本地 SQLite 数据库。
- **定时任务与报告导出**：支持按间隔或每日定时自动巡检，结果可导出为完整 HTML 报告，支持数据库一键备份。
- **Windows 原生体验**：内置系统托盘驻留、开机静默自启动（HKCU Run 注册表）、单实例锁，以及离线 WebView2 Runtime 自动检测与本地安装包引导。

## 目录结构

```text
.
├── main.go                    # 核心后端（SSH 采集、合规评估、SQLite、Wails 绑定）
├── autostart_windows.go       # Windows 开机自启动实现
├── tray_windows.go            # Windows 原生系统托盘与通知实现
├── webview2_windows.go        # 离线 WebView2 Runtime 检测与安装引导
├── *_other.go                 # 非 Windows 平台占位实现
├── frontend/dist/             # 内嵌前端单页应用与图标资源
├── build/                     # 应用图标与 Windows Manifest
├── wails.json                 # Wails v2 项目配置
├── versioninfo.json           # Windows 可执行文件版本信息配置
└── build_windows.bat          # Windows 一键编译脚本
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

编译产物位于 `build\bin\shaofeng.exe`。

### 启动参数与环境变量

```bash
shaofeng.exe [-db <path>] [-minimized] [-webview2-path <dir>]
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
