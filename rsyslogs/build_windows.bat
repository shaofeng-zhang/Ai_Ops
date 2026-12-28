@echo off
chcp 65001 >nul
echo [1/3] 拉取 Go 依赖...
go mod tidy
if errorlevel 1 goto :err

echo [2/3] 编译 Wails v2 智能日志服务软件（aiLogs.exe · 514 Rsyslog 服务 + 远端采集 + 日志保存 + AI 分析）...
set CGO_ENABLED=0
wails build -clean -platform windows/amd64 -ldflags "-s -w"
if errorlevel 1 goto :err

echo [3/3] 编译完成！输出文件：build\bin\aiLogs.exe
pause
exit /b 0

:err
echo 编译失败，请检查 Go 与 Wails CLI 环境（可运行 wails doctor 排查）。
pause
exit /b 1
