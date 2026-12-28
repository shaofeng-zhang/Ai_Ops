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
	hkcuRunSubKey  = `Software\Microsoft\Windows\CurrentVersion\Run`
	hkcuRunValName = "SupoolAiOps"

	hkeyCurrentUser   = uintptr(0x80000001)
	keyQueryValue     = 0x0001
	keySetValue       = 0x0002
	regSZ             = 1
	errSuccess        = 0
	errFileNotFound   = 2
	errMoreData       = 234
)

var (
	modAdvapi32          = syscall.NewLazyDLL("advapi32.dll")
	procRegOpenKeyExW    = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegCreateKeyExW  = modAdvapi32.NewProc("RegCreateKeyExW")
	procRegQueryValueExW = modAdvapi32.NewProc("RegQueryValueExW")
	procRegSetValueExW   = modAdvapi32.NewProc("RegSetValueExW")
	procRegDeleteValueW  = modAdvapi32.NewProc("RegDeleteValueW")
	procRegCloseKey      = modAdvapi32.NewProc("RegCloseKey")
)

type AutoStartStatus struct {
	Supported    bool   `json:"supported"`
	Enabled      bool   `json:"enabled"`
	Silent       bool   `json:"silent"`
	Command      string `json:"command"`
	ExePath      string `json:"exe_path"`
	RegPath      string `json:"reg_path"`
	PathMismatch bool   `json:"path_mismatch"`
}

func currentExePath() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	if abs, err := filepath.Abs(exe); err == nil {
		return abs
	}
	return exe
}

func buildAutoStartCmd(exePath string, silent bool) string {
	if silent {
		return fmt.Sprintf(`"%s" --minimized`, exePath)
	}
	return fmt.Sprintf(`"%s"`, exePath)
}

func queryHKCURunValue() (string, bool, error) {
	var hKey uintptr
	r1, _, _ := procRegOpenKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(utf16Ptr(hkcuRunSubKey))),
		0,
		keyQueryValue,
		uintptr(unsafe.Pointer(&hKey)),
	)
	if r1 != errSuccess {
		if r1 == errFileNotFound {
			return "", false, nil
		}
		return "", false, fmt.Errorf("打开注册表键失败 (code=%d)", r1)
	}
	defer procRegCloseKey.Call(hKey)

	valName := utf16Ptr(hkcuRunValName)
	var valType uint32
	var bufLen uint32
	r1, _, _ = procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valName)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		0,
		uintptr(unsafe.Pointer(&bufLen)),
	)
	if r1 == errFileNotFound {
		return "", false, nil
	}
	if r1 != errSuccess && r1 != errMoreData {
		return "", false, fmt.Errorf("查询注册表值失败 (code=%d)", r1)
	}
	if bufLen == 0 {
		return "", true, nil
	}
	buf := make([]uint16, (bufLen+1)/2)
	r1, _, _ = procRegQueryValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valName)),
		0,
		uintptr(unsafe.Pointer(&valType)),
		uintptr(unsafe.Pointer(&buf[0])),
		uintptr(unsafe.Pointer(&bufLen)),
	)
	if r1 != errSuccess {
		return "", false, fmt.Errorf("读取注册表值失败 (code=%d)", r1)
	}
	// 去除末尾 NUL 字符
	n := len(buf)
	for n > 0 && buf[n-1] == 0 {
		n--
	}
	return string(utf16.Decode(buf[:n])), true, nil
}

func getAutoStartStatus() AutoStartStatus {
	exe := currentExePath()
	st := AutoStartStatus{
		Supported: true,
		Silent:    true,
		ExePath:   exe,
		RegPath:   `HKCU\` + hkcuRunSubKey + `\` + hkcuRunValName,
	}
	cmd, exists, err := queryHKCURunValue()
	if err != nil || !exists || strings.TrimSpace(cmd) == "" {
		return st
	}
	st.Enabled = true
	st.Command = cmd
	lower := strings.ToLower(cmd)
	st.Silent = strings.Contains(lower, "--minimized") || strings.Contains(lower, "-minimized")
	if exe != "" && !strings.Contains(lower, strings.ToLower(exe)) {
		st.PathMismatch = true
	}
	return st
}

func setAutoStart(enabled bool, silent bool) error {
	var hKey uintptr
	var disp uint32
	r1, _, _ := procRegCreateKeyExW.Call(
		hkeyCurrentUser,
		uintptr(unsafe.Pointer(utf16Ptr(hkcuRunSubKey))),
		0,
		0,
		0,
		keySetValue,
		0,
		uintptr(unsafe.Pointer(&hKey)),
		uintptr(unsafe.Pointer(&disp)),
	)
	if r1 != errSuccess {
		return fmt.Errorf("打开/创建 HKCU Run 注册表键失败 (code=%d)", r1)
	}
	defer procRegCloseKey.Call(hKey)

	valName := utf16Ptr(hkcuRunValName)
	if !enabled {
		r1, _, _ = procRegDeleteValueW.Call(hKey, uintptr(unsafe.Pointer(valName)))
		if r1 != errSuccess && r1 != errFileNotFound {
			return fmt.Errorf("删除开机自启动注册表项失败 (code=%d)", r1)
		}
		return nil
	}

	exe := currentExePath()
	if exe == "" {
		return fmt.Errorf("无法获取当前可执行文件路径")
	}
	cmd := buildAutoStartCmd(exe, silent)
	encoded := utf16.Encode([]rune(cmd))
	encoded = append(encoded, 0)
	byteLen := uint32(len(encoded) * 2)

	r1, _, _ = procRegSetValueExW.Call(
		hKey,
		uintptr(unsafe.Pointer(valName)),
		0,
		regSZ,
		uintptr(unsafe.Pointer(&encoded[0])),
		uintptr(byteLen),
	)
	if r1 != errSuccess {
		return fmt.Errorf("写入开机自启动注册表项失败 (code=%d)", r1)
	}
	return nil
}
