# aiLogs · 智能日志服务软件（独立子项目）

由原 `AIOps` 项目分离出的独立 **智能日志服务软件**，基于 **Go + Wails v2 + SQLite** 构建，专注于本地 514 Rsyslog 接收服务、远端 Linux 主机 rsyslog 采集与转发管理、日志持久化保存与归档，以及 **AI 一键所选日志分析**。

## 核心功能

1. **本地 Rsyslog 服务（UDP / TCP 514 端口）**
   - 内置 RFC 3164 / RFC 5424 Syslog 协议解析器，支持 UDP 514 与 TCP 514 双协议实时监听（端口可自定义）。
   - 支持界面一键启动、停止、重启及发送测试 Syslog 数据包自检。
2. **远端 Rsyslog 采集功能**
   - 独立 SSH 远端主机管理（AES-256-GCM 加密凭据、支持跳板机与 CSV 批量导入）。
   - 一键巡检远端 Linux 主机 `rsyslog` 服务状态与 `/etc/rsyslog.conf`、`/etc/rsyslog.d/*.conf` 转发规则。
   - 支持一键向远端主机下发 `/etc/rsyslog.d/99-ailogs-forward.conf` 指向本机 514 端口，以及 SSH 拉取远端历史日志入库。
3. **日志保存与多格式导出**
   - SQLite（WAL 模式）持久化保存与多维检索（关键字、级别、主机、IP、应用、协议），支持按天/条数自动清理。
   - 支持同步归档保存为本地按日切分的 `.log` 文件（`logs/syslog-YYYY-MM-DD.log`），支持勾选或筛选结果一键导出为 `.log` / `.csv` / `.jsonl`。
4. **AI 一键选择的日志分析**
   - 在日志检索页勾选任意日志条目，点击「AI 一键分析所选日志」即可生成风险评级、异常聚类、根因推理与排查命令。
   - 兼容 OpenAI / Ollama / vLLM / DeepSeek 接口（API Key 加密落盘），未启用外部大模型时自动由内置 **离线智能日志专家引擎** 零联网完成分析。

## 构建与运行

### Windows 桌面版编译

```bat
build_windows.bat
```

或使用 Wails CLI：

```bash
go mod tidy
CGO_ENABLED=0 wails build -clean -platform windows/amd64 -ldflags "-s -w"
```

输出文件：`build/bin/aiLogs.exe`

### Linux 无界面服务模式运行（可选）

```bash
go build -tags webkit2_41 -o aiLogs .
./aiLogs -headless -listen 0.0.0.0:8514 -db ./ailogs.db
```

> 提示：在 Linux 上绑定特权端口 `514` 需要 `root` 权限或 `setcap cap_net_bind_service=+ep ./aiLogs`，也可在界面设置中改为非特权端口（如 `1514`）。
