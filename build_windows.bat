@echo off
chcp 65001 >nul
echo [1/3] 拉取 Go 依赖...
go get github.com/wailsapp/wails/v2@latest golang.org/x/crypto/ssh@latest modernc.org/sqlite@latest
if errorlevel 1 goto :err
go mod tidy
if errorlevel 1 goto :err

echo [2/3] 编译 Wails v2 原生 Windows 桌面单文件（数普智能巡检服务 · SUPOOL · 托盘 + 自启动 + WebView2 离线检测）...
set CGO_ENABLED=0
wails build -clean -platform windows/amd64 -ldflags "-s -w"
if errorlevel 1 goto :err

echo [3/3] 编译完成！输出文件：build\bin\数普智能巡检服务.exe
echo 提示：如需部署到未安装 WebView2 的旧版 Windows 离线机，可将
echo   MicrosoftEdgeWebView2RuntimeInstallerX64.exe
echo 放置于 数普智能巡检服务.exe 同目录，程序启动时将自动识别并引导安装。
pause
exit /b 0

:err
echo 编译失败，请检查 Go 与 Wails CLI 环境（可运行 wails doctor 排查）。
pause
exit /b 1
