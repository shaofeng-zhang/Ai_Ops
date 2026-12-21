//go:build windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

const (
	webview2ClientGUID = "{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}"
	hkeyLocalMachine   = uintptr(0x80000002)

	mbOK            = 0x00000000
	mbYesNo         = 0x00000004
	mbRetryCancel   = 0x00000005
	mbIconError     = 0x00000010
	mbIconWarning   = 0x00000030
	mbIconInfo      = 0x00000040
	mbSetForeground = 0x00010000
	mbTopMost       = 0x00040000

	idYes   = 6
	idRetry = 4

	ofnFileMustExist = 0x00001000
	ofnPathMustExist = 0x00000800
	ofnNoChangeDir   = 0x00000008

	seeMaskNoCloseProcess = 0x00000040
	swShowNormal          = 1
	errElevationRequired  = 740
)

var (
	modComdlg32          = syscall.NewLazyDLL("comdlg32.dll")
	procMessageBoxW      = modUser32.NewProc("MessageBoxW")
	procGetOpenFileNameW = modComdlg32.NewProc("GetOpenFileNameW")
	procShellExecuteExW  = modShell32.NewProc("ShellExecuteExW")
)

type WebView2Info struct {
	Available   bool   `json:"available"`
	Mode        string `json:"mode"`         // evergreen | fixed | missing
	Version     string `json:"version"`      // Evergreen 版本号（注册表 pv）
	BrowserPath string `json:"browser_path"` // Fixed Version 离线目录（传入 windows.Options.WebviewBrowserPath）
	Source      string `json:"source"`       // 检测来源说明
}

type openFileNameW struct {
	LStructSize       uint32
	HwndOwner         uintptr
	HInstance         uintptr
	LpstrFilter       *uint16
	LpstrCustomFilter *uint16
	NMaxCustFilter    uint32
	NFilterIndex      uint32
	LpstrFile         *uint16
	NMaxFile          uint32
	LpstrFileTitle    *uint16
	NMaxFileTitle     uint32
	LpstrInitialDir   *uint16
	LpstrTitle        *uint16
	Flags             uint32
	NFileOffset       uint16
	NFileExtension    uint16
	LpstrDefExt       *uint16
	LCustData         uintptr
	LpfnHook          uintptr
	LpTemplateName    *uint16
	PvReserved        uintptr
	DwReserved        uint32
	FlagsEx           uint32
}

type shellExecuteInfoW struct {
	CbSize         uint32
	FMask          uint32
	Hwnd           uintptr
	LpVerb         *uint16
	LpFile         *uint16
	LpParameters   *uint16
	LpDirectory    *uint16
	NShow          int32
	HInstApp       uintptr
	LpIDList       uintptr
	LpClass        *uint16
	HkeyClass      uintptr
	DwHotKey       uint32
	HIconOrMonitor uintptr
	HProcess       uintptr
}

func queryRegString(root uintptr, subKey, valueName string) (string, bool) {
	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		root,
		uintptr(unsafe.Pointer(utf16Ptr(subKey))),
		0,
		keyQueryValue,
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r1 != errSuccess {
		return "", false
	}
	defer procRegCloseKey.Call(hKey)

	valPtr := utf16Ptr(valueName)
	var valType uint32
	var bufLen uint32
	r1, _, _ = procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valPtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		0,
		uintptr(unsafe.Pointer(&bufLen)),
	)
	if (r1 != errSuccess && r1 != errMoreData) || bufLen == 0 {
		return "", false
	}
	buf := make([]uint16, (bufLen+1)/2)
	r1, _, _ = procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valPtr)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufLen)),
	)
	if r1 != errSuccess {
		return "", false
	}
	n := len(buf)
	for n > 0 && buf[n-1] == 0 {
		n--
	}
	return strings.TrimSpace(string(utf16.Decode(buf[:n]))), true
}

func isValidFixedWebView2Dir(dir string) bool {
	if strings.TrimSpace(dir) == "" {
		return false
	}
	exePath := filepath.Join(dir, "msedgewebview2.exe")
	if st, err := os.Stat(exePath); err == nil && !st.IsDir() {
		return true
	}
	return false
}

func findFixedWebView2Dir(customPath string) string {
	candidates := []string{}
	if strings.TrimSpace(customPath) != "" {
		candidates = append(candidates, customPath)
	}
	if exe := currentExePath(); exe != "" {
		base := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(base, "WebView2Runtime"),
			filepath.Join(base, "WebView2"),
			filepath.Join(base, "runtime", "WebView2"),
			filepath.Join(base, "runtime", "WebView2Runtime"),
		)
	}
	for _, dir := range candidates {
		if isValidFixedWebView2Dir(dir) {
			if abs, err := filepath.Abs(dir); err == nil {
				return abs
			}
			return dir
		}
	}
	return ""
}

// detectWebView2 依次检测本地 Fixed Version 离线目录与系统 Evergreen WebView2 注册表项
func detectWebView2(customPath string) WebView2Info {
	// 1. 优先检查本地免安装 Fixed Version Runtime（纯离线便携模式）
	if fixedDir := findFixedWebView2Dir(customPath); fixedDir != "" {
		return WebView2Info{
			Available:   true,
			Mode:        "fixed",
			Version:     "Fixed Version（本地免安装）",
			BrowserPath: fixedDir,
			Source:      fixedDir,
		}
	}

	// 2. 检查微软官方 Evergreen WebView2 Runtime 注册表（64位/32位系统级 + 当前用户级）
	checks := []struct {
		root   uintptr
		subKey string
		label  string
	}{
		{
			hkeyLocalMachine,
			`SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\` + webview2ClientGUID,
			"系统级 Evergreen (HKLM WOW6432Node)",
		},
		{
			hkeyLocalMachine,
			`SOFTWARE\Microsoft\EdgeUpdate\Clients\` + webview2ClientGUID,
			"系统级 Evergreen (HKLM)",
		},
		{
			hkeyCurrentUser,
			`Software\Microsoft\EdgeUpdate\Clients\` + webview2ClientGUID,
			"用户级 Evergreen (HKCU)",
		},
	}
	for _, c := range checks {
		if pv, ok := queryRegString(c.root, c.subKey, "pv"); ok && pv != "" && pv != "0.0.0.0" {
			return WebView2Info{
				Available: true,
				Mode:      "evergreen",
				Version:   pv,
				Source:    c.label,
			}
		}
	}

	return WebView2Info{
		Available: false,
		Mode:      "missing",
		Source:    "未检测到 WebView2 Runtime",
	}
}

// findLocalWebView2Installer 自动扫描可执行文件同目录及常见子目录中的本地离线安装包
func findLocalWebView2Installer() string {
	exe := currentExePath()
	if exe == "" {
		return ""
	}
	base := filepath.Dir(exe)
	dirs := []string{
		base,
		filepath.Join(base, "deps"),
		filepath.Join(base, "runtime"),
		filepath.Join(base, "webview2"),
		filepath.Join(base, "tools"),
	}
	preferredNames := []string{
		"MicrosoftEdgeWebView2RuntimeInstallerX64.exe",
		"MicrosoftEdgeWebView2RuntimeInstallerX86.exe",
		"MicrosoftEdgeWebView2RuntimeInstallerARM64.exe",
		"MicrosoftEdgeWebview2Setup.exe",
	}
	for _, dir := range dirs {
		for _, name := range preferredNames {
			p := filepath.Join(dir, name)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	// 模糊匹配包含 webview2 且后缀为 .exe 的本地安装包
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			low := strings.ToLower(e.Name())
			if strings.HasSuffix(low, ".exe") && strings.Contains(low, "webview2") &&
				(strings.Contains(low, "install") || strings.Contains(low, "setup") || strings.Contains(low, "runtime")) {
				return filepath.Join(dir, e.Name())
			}
		}
	}
	return ""
}

func showWinMessageBox(title, body string, flags uint32) int {
	ret, _, _ := procMessageBoxW.Call(
		0,
		uintptr(unsafe.Pointer(utf16Ptr(body))),
		uintptr(unsafe.Pointer(utf16Ptr(title))),
		uintptr(flags),
	)
	return int(ret)
}

func pickOfflineWebView2Installer(initDir string) string {
	fileBuf := make([]uint16, 4096)
	filterRaw := "WebView2 离线安装包 (*.exe)\x00*webview2*.exe;*.exe\x00所有文件 (*.*)\x00*.*\x00\x00"
	filterUTF16 := utf16.Encode([]rune(filterRaw))

	ofn := openFileNameW{
		LStructSize: uint32(unsafe.Sizeof(openFileNameW{})),
		LpstrFilter: &filterUTF16[0],
		LpstrFile:   &fileBuf[0],
		NMaxFile:    uint32(len(fileBuf)),
		LpstrTitle:  utf16Ptr("选择本地 Microsoft Edge WebView2 离线安装包 (.exe)"),
		Flags:       ofnFileMustExist | ofnPathMustExist | ofnNoChangeDir,
	}
	if initDir != "" {
		ofn.LpstrInitialDir = utf16Ptr(initDir)
	}
	ret, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if ret == 0 {
		return ""
	}
	n := 0
	for n < len(fileBuf) && fileBuf[n] != 0 {
		n++
	}
	return strings.TrimSpace(string(utf16.Decode(fileBuf[:n])))
}

func runInstallerAndWait(installerPath string) error {
	launch := func(verb string) error {
		sei := shellExecuteInfoW{
			CbSize:      uint32(unsafe.Sizeof(shellExecuteInfoW{})),
			FMask:       seeMaskNoCloseProcess,
			LpVerb:      utf16Ptr(verb),
			LpFile:      utf16Ptr(installerPath),
			LpDirectory: utf16Ptr(filepath.Dir(installerPath)),
			NShow:       swShowNormal,
		}
		ret, _, callErr := procShellExecuteExW.Call(uintptr(unsafe.Pointer(&sei)))
		if ret == 0 {
			return callErr
		}
		if sei.HProcess != 0 {
			defer syscall.CloseHandle(syscall.Handle(sei.HProcess))
			_, _ = syscall.WaitForSingleObject(syscall.Handle(sei.HProcess), syscall.INFINITE)
		}
		return nil
	}

	err := launch("open")
	if err != nil {
		if errno, ok := err.(syscall.Errno); ok && errno == errElevationRequired {
			return launch("runas")
		}
	}
	return err
}

// ensureWebView2Ready 在 Wails 窗口初始化前检测 WebView2 运行环境；
// 若未安装，弹出中文提示并支持一键启动同目录离线安装包或手动浏览选择本地离线包。
func ensureWebView2Ready(customPath string) (WebView2Info, bool) {
	info := detectWebView2(customPath)
	if info.Available {
		return info, true
	}

	exeDir := ""
	if exe := currentExePath(); exe != "" {
		exeDir = filepath.Dir(exe)
	}

	for {
		localInstaller := findLocalWebView2Installer()
		var installerToRun string

		if localInstaller != "" {
			msg := fmt.Sprintf(
				"检测到当前 Windows 系统尚未安装 Microsoft Edge WebView2 Runtime，shaofeng 桌面界面无法直接启动。\n\n"+
					"已在本地检测到离线安装包：\n%s\n\n"+
					"• 点击「是(Y)」立即运行该离线安装包（安装完成后将自动启动 shaofeng）；\n"+
					"• 点击「否(N)」取消并退出程序。",
				localInstaller,
			)
			choice := showWinMessageBox("shaofeng · 缺少运行环境 (WebView2 Runtime)", msg, mbYesNo|mbIconWarning|mbSetForeground|mbTopMost)
			if choice != idYes {
				return info, false
			}
			installerToRun = localInstaller
		} else {
			msg := "检测到当前 Windows 系统尚未安装 Microsoft Edge WebView2 Runtime，shaofeng 桌面界面无法直接启动。\n\n" +
				"【离线环境部署说明】\n" +
				"方式一（推荐）：将微软官方 Evergreen 独立离线安装包\n" +
				"  MicrosoftEdgeWebView2RuntimeInstallerX64.exe\n" +
				"拷贝至本机（放置于 shaofeng.exe 同目录可自动识别）。\n\n" +
				"方式二（免安装便携）：将官方 Fixed Version 离线包解压至\n" +
				"  shaofeng.exe 同目录的 WebView2Runtime 文件夹即可直接运行。\n\n" +
				"• 点击「是(Y)」手动浏览选择本机已有的 WebView2 离线安装包并立即安装；\n" +
				"• 点击「否(N)」退出程序。"
			choice := showWinMessageBox("shaofeng · 缺少运行环境 (WebView2 Runtime)", msg, mbYesNo|mbIconWarning|mbSetForeground|mbTopMost)
			if choice != idYes {
				return info, false
			}
			installerToRun = pickOfflineWebView2Installer(exeDir)
			if installerToRun == "" {
				return info, false
			}
		}

		if err := runInstallerAndWait(installerToRun); err != nil {
			retry := showWinMessageBox(
				"shaofeng · 启动离线安装包失败",
				fmt.Sprintf("无法启动所选离线安装包：\n%s\n\n错误原因：%v\n\n点击「重试」重新选择安装包，或点击「取消」退出。", installerToRun, err),
				mbRetryCancel|mbIconError|mbSetForeground|mbTopMost,
			)
			if retry == idRetry {
				continue
			}
			return info, false
		}

		// 安装进程结束后重新校验 WebView2 是否已就绪
		info = detectWebView2(customPath)
		if info.Available {
			return info, true
		}

		retry := showWinMessageBox(
			"shaofeng · 尚未检测到 WebView2 Runtime",
			"安装程序已退出，但系统仍未检测到有效的 WebView2 Runtime（可能取消了安装或 UAC 授权）。\n\n点击「重试」重新检测或选择离线安装包，点击「取消」退出程序。",
			mbRetryCancel|mbIconWarning|mbSetForeground|mbTopMost,
		)
		if retry != idRetry {
			return info, false
		}
	}
}
