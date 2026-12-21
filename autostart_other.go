//go:build !windows

package main

import "errors"

type AutoStartStatus struct {
	Supported    bool   `json:"supported"`
	Enabled      bool   `json:"enabled"`
	Silent       bool   `json:"silent"`
	Command      string `json:"command"`
	ExePath      string `json:"exe_path"`
	RegPath      string `json:"reg_path"`
	PathMismatch bool   `json:"path_mismatch"`
}

func getAutoStartStatus() AutoStartStatus {
	return AutoStartStatus{Supported: false, Silent: true}
}

func setAutoStart(enabled bool, silent bool) error {
	return errors.New("开机自启动注册表配置仅支持 Windows 平台")
}
