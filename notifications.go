package main

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"time"
)

// NotifyAutoCloseSeconds 后台固化通知自动消失时长（60 秒），用户也可手动点击「确认」立即消失
const NotifyAutoCloseSeconds = 60

// NotificationRecord 单条历史通知记录
type NotificationRecord struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Message      string `json:"message"`
	Level        string `json:"level"`        // info | success | warn | error
	Source       string `json:"source"`       // 来源模块，如 安全加固 / 报告导出 / 主机管理
	Acknowledged bool   `json:"acknowledged"` // 是否已手动点击确认
	CreatedAt    string `json:"created_at"`
	AckAt        string `json:"ack_at,omitempty"`
}

func normalizeNotificationLevel(lvl string) string {
	switch strings.ToLower(strings.TrimSpace(lvl)) {
	case "success", "ok":
		return "success"
	case "warn", "warning":
		return "warn"
	case "error", "err", "crit", "danger":
		return "error"
	default:
		return "info"
	}
}

func (s *SQLStore) AddNotification(n NotificationRecord) (NotificationRecord, error) {
	if strings.TrimSpace(n.ID) == "" {
		n.ID = newID("ntf_")
	}
	n.Level = normalizeNotificationLevel(n.Level)
	n.Title = strings.TrimSpace(n.Title)
	n.Message = strings.TrimSpace(n.Message)
	n.Source = strings.TrimSpace(n.Source)
	if n.Title == "" {
		switch n.Level {
		case "success":
			n.Title = "操作成功"
		case "warn":
			n.Title = "告警提示"
		case "error":
			n.Title = "操作失败"
		default:
			n.Title = "系统通知"
		}
	}
	if n.Source == "" {
		n.Source = "系统"
	}
	if n.CreatedAt == "" {
		n.CreatedAt = time.Now().Format("2006-01-02 15:04:05")
	}
	ackInt := 0
	if n.Acknowledged {
		ackInt = 1
		if n.AckAt == "" {
			n.AckAt = n.CreatedAt
		}
	}
	_, err := s.db.Exec(
		`INSERT INTO notifications(id, title, message, level, source, acknowledged, created_at, ack_at) VALUES(?,?,?,?,?,?,?,?)`,
		n.ID, n.Title, n.Message, n.Level, n.Source, ackInt, n.CreatedAt, n.AckAt,
	)
	return n, err
}

func (s *SQLStore) ListNotifications(limit int) ([]NotificationRecord, error) {
	var (
		rows interface {
			Next() bool
			Scan(dest ...any) error
			Close() error
		}
		err error
	)
	if limit > 0 {
		rows, err = s.db.Query(
			`SELECT id, title, message, level, source, acknowledged, created_at, ack_at FROM notifications ORDER BY created_at DESC, rowid DESC LIMIT ?`,
			limit,
		)
	} else {
		rows, err = s.db.Query(
			`SELECT id, title, message, level, source, acknowledged, created_at, ack_at FROM notifications ORDER BY created_at DESC, rowid DESC`,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]NotificationRecord, 0)
	for rows.Next() {
		var r NotificationRecord
		var ackInt int
		if err := rows.Scan(&r.ID, &r.Title, &r.Message, &r.Level, &r.Source, &ackInt, &r.CreatedAt, &r.AckAt); err == nil {
			r.Acknowledged = ackInt != 0
			out = append(out, r)
		}
	}
	return out, nil
}

func (s *SQLStore) CountUnreadNotifications() int {
	var cnt int
	_ = s.db.QueryRow(`SELECT COUNT(1) FROM notifications WHERE acknowledged = 0`).Scan(&cnt)
	return cnt
}

func (s *SQLStore) AckNotification(id string, ackAll bool) error {
	now := time.Now().Format("2006-01-02 15:04:05")
	if ackAll || strings.TrimSpace(id) == "" || strings.EqualFold(strings.TrimSpace(id), "all") {
		_, err := s.db.Exec(`UPDATE notifications SET acknowledged = 1, ack_at = ? WHERE acknowledged = 0`, now)
		return err
	}
	_, err := s.db.Exec(`UPDATE notifications SET acknowledged = 1, ack_at = ? WHERE id = ?`, now, strings.TrimSpace(id))
	return err
}

func (s *SQLStore) DeleteNotification(id string, clearAll bool) error {
	if clearAll {
		_, err := s.db.Exec(`DELETE FROM notifications`)
		return err
	}
	_, err := s.db.Exec(`DELETE FROM notifications WHERE id = ?`, strings.TrimSpace(id))
	return err
}

func (srv *Server) handleNotifications(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		list, err := srv.store.ListNotifications(0)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"notifications":  list,
			"unread_count":   srv.store.CountUnreadNotifications(),
			"auto_close_sec": NotifyAutoCloseSeconds,
		})
	case http.MethodPost:
		var req struct {
			Title   string `json:"title"`
			Message string `json:"message"`
			Level   string `json:"level"`
			Source  string `json:"source"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请求格式错误"})
			return
		}
		rec, err := srv.store.AddNotification(NotificationRecord{
			Title:   req.Title,
			Message: req.Message,
			Level:   req.Level,
			Source:  req.Source,
		})
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":             true,
			"notification":   rec,
			"unread_count":   srv.store.CountUnreadNotifications(),
			"auto_close_sec": NotifyAutoCloseSeconds,
		})
	case http.MethodDelete:
		clearAll := r.URL.Query().Get("all") == "1" || r.URL.Query().Get("all") == "true"
		id := r.URL.Query().Get("id")
		if !clearAll && strings.TrimSpace(id) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "缺少通知 id"})
			return
		}
		if err := srv.store.DeleteNotification(id, clearAll); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":           true,
			"unread_count": srv.store.CountUnreadNotifications(),
		})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
	}
}

func (srv *Server) handleNotificationsAck(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "方法不支持"})
		return
	}
	var req struct {
		ID  string `json:"id"`
		All bool   `json:"all"`
	}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req)
	if err := srv.store.AckNotification(req.ID, req.All); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"unread_count": srv.store.CountUnreadNotifications(),
	})
}
