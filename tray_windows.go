//go:build windows

package main

import (
	_ "embed"
	"encoding/binary"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

//go:embed tray.ico
var trayIconBytes []byte

var (
	modKernel32 = syscall.NewLazyDLL("kernel32.dll")
	modUser32   = syscall.NewLazyDLL("user32.dll")
	modShell32  = syscall.NewLazyDLL("shell32.dll")

	procGetModuleHandleW         = modKernel32.NewProc("GetModuleHandleW")
	procRegisterClassExW         = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW          = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW           = modUser32.NewProc("DefWindowProcW")
	procDestroyWindow            = modUser32.NewProc("DestroyWindow")
	procGetMessageW              = modUser32.NewProc("GetMessageW")
	procTranslateMessage         = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW         = modUser32.NewProc("DispatchMessageW")
	procPostMessageW             = modUser32.NewProc("PostMessageW")
	procPostQuitMessage          = modUser32.NewProc("PostQuitMessage")
	procRegisterWindowMessageW   = modUser32.NewProc("RegisterWindowMessageW")
	procCreatePopupMenu          = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW              = modUser32.NewProc("AppendMenuW")
	procSetMenuDefaultItem       = modUser32.NewProc("SetMenuDefaultItem")
	procTrackPopupMenu           = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu              = modUser32.NewProc("DestroyMenu")
	procGetCursorPos             = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow      = modUser32.NewProc("SetForegroundWindow")
	procCreateIconFromResourceEx = modUser32.NewProc("CreateIconFromResourceEx")
	procLoadIconW                = modUser32.NewProc("LoadIconW")
	procDestroyIcon              = modUser32.NewProc("DestroyIcon")
	procShellNotifyIconW         = modShell32.NewProc("Shell_NotifyIconW")
)

const (
	wmNull          = 0x0000
	wmDestroy       = 0x0002
	wmClose         = 0x0010
	wmContextMenu   = 0x007B
	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmApp           = 0x8000
	wmTrayIcon      = wmApp + 1
	wmTrayNotify    = wmApp + 2

	nimAdd    = 0x00000000
	nimModify = 0x00000001
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004
	nifInfo    = 0x00000010
	niifInfo   = 0x00000001

	mfString    = 0x00000000
	mfUnchecked = 0x00000000
	mfChecked   = 0x00000008
	mfSeparator = 0x00000800

	tpmLeftAlign   = 0x0000
	tpmRightButton = 0x0002
	tpmBottomAlign = 0x0020
	tpmNoNotify    = 0x0080
	tpmReturnCmd   = 0x0100

	idiApplication = 32512

	menuShowWindow = 1001
	menuHideWindow = 1002
	menuRunDaily   = 1003
	menuRunComp    = 1004
	menuAutoStart  = 1005
	menuQuitApp    = 1099
)

type winPoint struct {
	X int32
	Y int32
}

type winMsg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type wndClassExW struct {
	cbSize        uint32
	style         uint32
	lpfnWndProc   uintptr
	cbClsExtra    int32
	cbWndExtra    int32
	hInstance     uintptr
	hIcon         uintptr
	hCursor       uintptr
	hbrBackground uintptr
	lpszMenuName  *uint16
	lpszClassName *uint16
	hIconSm       uintptr
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UTimeout         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         [16]byte
	HBalloonIcon     uintptr
}

type winTray struct {
	app        *WailsApp
	hwnd       atomic.Uintptr
	hIcon      uintptr
	nid        notifyIconDataW
	taskbarMsg uint32
	closed     atomic.Bool

	notifyMu  sync.Mutex
	pendTitle string
	pendBody  string
}

func copyUTF16(dst []uint16, s string) {
	for i := range dst {
		dst[i] = 0
	}
	if len(dst) <= 1 {
		return
	}
	encoded := utf16.Encode([]rune(s))
	if len(encoded) >= len(dst) {
		encoded = encoded[:len(dst)-1]
	}
	copy(dst, encoded)
}

func utf16Ptr(s string) *uint16 {
	u := utf16.Encode([]rune(s))
	u = append(u, 0)
	return &u[0]
}

func loadTrayIcon() uintptr {
	if len(trayIconBytes) >= 22 {
		size := binary.LittleEndian.Uint32(trayIconBytes[14:18])
		offset := binary.LittleEndian.Uint32(trayIconBytes[18:22])
		if size > 0 && int(offset)+int(size) <= len(trayIconBytes) {
			hIcon, _, _ := procCreateIconFromResourceEx.Call(
				uintptr(unsafe.Pointer(&trayIconBytes[offset])),
				uintptr(size),
				1,          // TRUE = icon
				0x00030000, // version
				32,
				32,
				0, // LR_DEFAULTCOLOR
			)
			if hIcon != 0 {
				return hIcon
			}
		}
	}
	hIcon, _, _ := procLoadIconW.Call(0, idiApplication)
	return hIcon
}

func startSystemTray(app *WailsApp) *winTray {
	t := &winTray{app: app}
	go t.runLoop()
	return t
}

func (t *winTray) runLoop() {
	// Win32 窗口与消息循环必须固定在同一个 OS 线程
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	hInst, _, _ := procGetModuleHandleW.Call(0)
	className := utf16Ptr("SupoolAiOpsTrayWindowClass")
	winTitle := utf16Ptr("supool-aiops-tray")

	tbMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(utf16Ptr("TaskbarCreated"))))
	t.taskbarMsg = uint32(tbMsg)

	wndProc := syscall.NewCallback(func(hwnd, msg, wParam, lParam uintptr) uintptr {
		return t.handleWndProc(hwnd, uint32(msg), wParam, lParam)
	})

	wc := wndClassExW{
		cbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
		lpfnWndProc:   wndProc,
		hInstance:     hInst,
		lpszClassName: className,
	}
	_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))

	// 使用隐藏顶层窗口（非 HWND_MESSAGE），可接收 Explorer 重启后的 TaskbarCreated 广播
	hwnd, _, _ := procCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(className)),
		uintptr(unsafe.Pointer(winTitle)),
		0,
		0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		return
	}
	t.hwnd.Store(hwnd)

	t.hIcon = loadTrayIcon()
	t.nid = notifyIconDataW{
		CbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		HWnd:             hwnd,
		UID:              1,
		UFlags:           nifMessage | nifIcon | nifTip,
		UCallbackMessage: wmTrayIcon,
		HIcon:            t.hIcon,
	}
	copyUTF16(t.nid.SzTip[:], "数普智能巡检服务 · Linux巡检与GB/T 22239-2019等保合规（后台运行中）")
	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&t.nid)))

	// 若在消息循环就绪前已触发退出，立即清理
	if t.closed.Load() {
		_, _, _ = procPostMessageW.Call(hwnd, wmClose, 0, 0)
	}

	var m winMsg
	for {
		ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func (t *winTray) handleWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	if t.taskbarMsg != 0 && msg == t.taskbarMsg {
		// Windows 资源管理器重启后自动恢复托盘图标
		t.nid.UFlags = nifMessage | nifIcon | nifTip
		_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&t.nid)))
		return 0
	}

	switch msg {
	case wmTrayIcon:
		ev := uint32(lParam & 0xffff)
		switch ev {
		case wmLButtonUp, wmLButtonDblClk:
			go t.app.showWindow()
		case wmRButtonUp, wmContextMenu:
			t.showContextMenu(hwnd)
		}
		return 0

	case wmTrayNotify:
		t.notifyMu.Lock()
		title, body := t.pendTitle, t.pendBody
		t.notifyMu.Unlock()
		copyUTF16(t.nid.SzInfoTitle[:], title)
		copyUTF16(t.nid.SzInfo[:], body)
		t.nid.UFlags = nifInfo
		t.nid.DwInfoFlags = niifInfo
		_, _, _ = procShellNotifyIconW.Call(nimModify, uintptr(unsafe.Pointer(&t.nid)))
		t.nid.UFlags = nifMessage | nifIcon | nifTip
		return 0

	case wmClose:
		_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&t.nid)))
		if t.hIcon != 0 {
			_, _, _ = procDestroyIcon.Call(t.hIcon)
			t.hIcon = 0
		}
		_, _, _ = procDestroyWindow.Call(hwnd)
		return 0

	case wmDestroy:
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}

	ret, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return ret
}

func appendMenuItem(hMenu uintptr, id uintptr, label string) {
	_, _, _ = procAppendMenuW.Call(hMenu, mfString, id, uintptr(unsafe.Pointer(utf16Ptr(label))))
}

func (t *winTray) showContextMenu(hwnd uintptr) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	appendMenuItem(hMenu, menuShowWindow, "显示主界面")
	appendMenuItem(hMenu, menuHideWindow, "隐藏到托盘")
	_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	appendMenuItem(hMenu, menuRunDaily, "立即执行日常巡检")
	appendMenuItem(hMenu, menuRunComp, "立即执行等保合规检测（GB/T 22239-2019）")
	_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	asFlags := uintptr(mfString | mfUnchecked)
	if getAutoStartStatus().Enabled {
		asFlags = uintptr(mfString | mfChecked)
	}
	_, _, _ = procAppendMenuW.Call(hMenu, asFlags, menuAutoStart, uintptr(unsafe.Pointer(utf16Ptr("开机自启动（静默托盘）"))))
	_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	appendMenuItem(hMenu, menuQuitApp, "退出数普智能巡检服务")

	// 默认加粗首项「显示主界面」
	_, _, _ = procSetMenuDefaultItem.Call(hMenu, menuShowWindow, 0)

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(hwnd)

	cmd, _, _ := procTrackPopupMenu.Call(
		hMenu,
		tpmLeftAlign|tpmBottomAlign|tpmRightButton|tpmNoNotify|tpmReturnCmd,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		hwnd,
		0,
	)
	_, _, _ = procPostMessageW.Call(hwnd, wmNull, 0, 0)

	switch uint32(cmd) {
	case menuShowWindow:
		go t.app.showWindow()
	case menuHideWindow:
		go t.app.hideToTray()
	case menuRunDaily:
		go t.app.triggerFromTray("daily")
	case menuRunComp:
		go t.app.triggerFromTray("compliance")
	case menuAutoStart:
		go t.app.toggleAutoStartFromTray()
	case menuQuitApp:
		go t.app.requestQuit()
	}
}

func (t *winTray) Notify(title, body string) {
	if t == nil || t.closed.Load() {
		return
	}
	h := t.hwnd.Load()
	if h == 0 {
		return
	}
	t.notifyMu.Lock()
	t.pendTitle = title
	t.pendBody = body
	t.notifyMu.Unlock()
	_, _, _ = procPostMessageW.Call(h, wmTrayNotify, 0, 0)
}

func (t *winTray) Close() {
	if t == nil {
		return
	}
	if !t.closed.CompareAndSwap(false, true) {
		return
	}
	if h := t.hwnd.Swap(0); h != 0 {
		_, _, _ = procPostMessageW.Call(h, wmClose, 0, 0)
	}
}
