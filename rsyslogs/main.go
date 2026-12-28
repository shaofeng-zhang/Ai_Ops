package main

import (
	"context"
	"embed"
	"flag"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	wailsrt "github.com/wailsapp/wails/v2/pkg/runtime"
)

//go:embed all:frontend/dist
var webAssets embed.FS

type LogWailsApp struct {
	ctx      context.Context
	srv      *LogAppServer
	store    *SQLStore
	receiver *SyslogReceiver
}

func (a *LogWailsApp) startup(ctx context.Context) {
	a.ctx = ctx
}

func (a *LogWailsApp) shutdown(ctx context.Context) {
	if a.receiver != nil {
		a.receiver.Stop()
	}
	if a.store != nil {
		a.store.Close()
	}
}

func (a *LogWailsApp) requestQuit() {
	if a.receiver != nil {
		a.receiver.Stop()
	}
	if a.ctx != nil {
		wailsrt.Quit(a.ctx)
	}
}

func main() {
	exePath, _ := os.Executable()
	defaultDB := filepath.Join(filepath.Dir(exePath), "ailogs.db")

	dbPath := flag.String("db", defaultDB, "SQLite 日志数据库文件路径")
	headless := flag.Bool("headless", false, "以无界面 Web 服务模式运行（适用于 Linux 服务器部署）")
	listenAddr := flag.String("listen", "127.0.0.1:8514", "headless 模式下 Web 管理界面监听地址")
	flag.Parse()

	store, err := openSQLStore(*dbPath)
	if err != nil {
		log.Fatalf("初始化日志数据库失败: %v", err)
	}

	distFS, err := fs.Sub(webAssets, "frontend/dist")
	if err != nil {
		log.Fatalf("加载内嵌前端资源失败: %v", err)
	}

	receiver := newSyslogReceiver(store)
	cfg := store.GetSyslogConfig()
	if cfg.AutoStart {
		if err := receiver.Start(cfg); err != nil {
			log.Printf("自动启动本地 Rsyslog 服务警告（可在界面调整端口后手动启动）: %v", err)
		}
	}

	// 后台定期按保留策略清理过期日志
	go func() {
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for range ticker.C {
			c := store.GetSyslogConfig()
			_, _ = store.PurgeLogs(c.RetentionDays, c.MaxLogs)
		}
	}()

	app := &LogWailsApp{
		store:    store,
		receiver: receiver,
	}
	srv := &LogAppServer{
		store:    store,
		receiver: receiver,
		webFS:    distFS,
		onQuit:   app.requestQuit,
	}
	app.srv = srv
	mux := srv.newMux()

	if *headless {
		httpSrv := &http.Server{Addr: *listenAddr, Handler: mux}
		srv.onQuit = func() {
			_ = httpSrv.Shutdown(context.Background())
		}
		go func() {
			sigCh := make(chan os.Signal, 1)
			signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
			<-sigCh
			receiver.Stop()
			store.Close()
			_ = httpSrv.Shutdown(context.Background())
		}()
		log.Printf("aiLogs 智能日志服务已启动（Web UI: http://%s）", *listenAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("Web 服务异常退出: %v", err)
		}
		return
	}

	err = wails.Run(&options.App{
		Title:     "aiLogs · 智能日志服务（514 Rsyslog / 远端采集 / AI 日志分析）",
		Width:     1360,
		Height:    860,
		MinWidth:  1024,
		MinHeight: 680,
		AssetServer: &assetserver.Options{
			Assets:  distFS,
			Handler: mux,
		},
		BackgroundColour: &options.RGBA{R: 242, G: 246, B: 251, A: 255},
		OnStartup:        app.startup,
		OnShutdown:       app.shutdown,
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
		},
	})
	if err != nil {
		log.Fatalf("启动桌面窗口失败: %v", err)
	}
}
