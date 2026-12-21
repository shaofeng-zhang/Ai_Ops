//go:build !windows

package main

type WebView2Info struct {
	Available   bool   `json:"available"`
	Mode        string `json:"mode"`
	Version     string `json:"version"`
	BrowserPath string `json:"browser_path"`
	Source      string `json:"source"`
}

func detectWebView2(customPath string) WebView2Info {
	return WebView2Info{Available: true, Mode: "native", Version: "N/A", Source: "非 Windows 平台"}
}

func ensureWebView2Ready(customPath string) (WebView2Info, bool) {
	return detectWebView2(customPath), true
}
