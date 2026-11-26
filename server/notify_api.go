package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// ★ P2-7: 通知渠道 CRUD + 投递历史 + 重发。
//
// 两条安全约束:
//  1. webhook URL 含凭据, 出口一律掩码; 掩码回传不覆盖真实地址。
//  2. **改地址必须显式表态**。仅凭"URL 字段非空"就改地址是不够的 ——
//     前端可能把掩码串原样回传。这里要求 change_url=true 才接受新地址,
//     避免一次"只改名字"把渠道指向别处(或指回掩码串导致静默失效)。

var notifyKinds = map[string]bool{
	"slack": true, "wecom": true, "feishu": true,
	"dingtalk": true, "discord": true, "webhook": true,
}

var notifyEventKinds = map[string]bool{
	"finding": true, "task_done": true, "task_failed": true,
	"approval_pending": true, "guard_block": true,
}

func (s *Server) listNotifyChannels(w http.ResponseWriter, r *http.Request) {
	rows, err := s.pool.Query(r.Context(), `
		SELECT id, name, kind, url, secret, events, min_severity, mode, enabled, rate_per_min, created_at
		FROM notify_channels ORDER BY created_at`)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id, name, kind, rawURL, secret, eventsJSON, minSev, mode string
		var enabled bool
		var rate int
		var ts time.Time
		if err := rows.Scan(&id, &name, &kind, &rawURL, &secret, &eventsJSON, &minSev, &mode, &enabled, &rate, &ts); err != nil {
			continue
		}
		var subs []string
		_ = json.Unmarshal([]byte(eventsJSON), &subs)
		if subs == nil {
			subs = []string{}
		}
		out = append(out, map[string]any{
			"id": id, "name": name, "kind": kind,
			"url": maskNotifyURL(rawURL), "has_secret": secret != "",
			"events": subs, "min_severity": minSev, "mode": mode,
			"enabled": enabled, "rate_per_min": rate, "created_at": ts,
		})
	}
	writeJSON(w, 200, map[string]any{"items": out, "pending": s.pendingNotifyCount(r.Context())})
}

type notifyChannelReq struct {
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	URL         string   `json:"url"`
	Secret      string   `json:"secret"`
	Events      []string `json:"events"`
	MinSeverity string   `json:"min_severity"`
	Mode        string   `json:"mode"`
	Enabled     *bool    `json:"enabled"`
	RatePerMin  *int     `json:"rate_per_min"`
	ChangeURL   bool     `json:"change_url"`
}

func validateChannelReq(req notifyChannelReq, creating bool) string {
	if creating {
		if !notifyKinds[req.Kind] {
			return "kind must be one of slack, wecom, feishu, dingtalk, discord, webhook"
		}
		if err := validateNotifyURL(req.URL); err != nil {
			return "url: " + err.Error()
		}
	} else if req.ChangeURL {
		if err := validateNotifyURL(req.URL); err != nil {
			return "url: " + err.Error()
		}
	}
	for _, e := range req.Events {
		if e != "*" && !notifyEventKinds[e] {
			return "unknown event kind: " + e
		}
	}
	if req.MinSeverity != "" {
		switch strings.ToLower(req.MinSeverity) {
		case "info", "low", "medium", "high", "critical":
		default:
			return "min_severity must be info, low, medium, high or critical"
		}
	}
	if req.Mode != "" && req.Mode != "realtime" && req.Mode != "digest" {
		return "mode must be realtime or digest"
	}
	if req.RatePerMin != nil && (*req.RatePerMin < 1 || *req.RatePerMin > 600) {
		return "rate_per_min must be between 1 and 600"
	}
	return ""
}

func (s *Server) createNotifyChannel(w http.ResponseWriter, r *http.Request) {
	req, err := decode[notifyChannelReq](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	if msg := validateChannelReq(req, true); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = req.Kind
	}
	minSev, mode := req.MinSeverity, req.Mode
	if minSev == "" {
		minSev = "low"
	}
	if mode == "" {
		mode = "realtime"
	}
	enabled, rate := true, 20
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.RatePerMin != nil {
		rate = *req.RatePerMin
	}
	events := req.Events
	if events == nil {
		events = []string{}
	}
	var id string
	if err := s.pool.QueryRow(r.Context(), `
		INSERT INTO notify_channels(name, kind, url, secret, events, min_severity, mode, enabled, rate_per_min)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id`,
		name, req.Kind, strings.TrimSpace(req.URL), req.Secret, mustJSON(events),
		strings.ToLower(minSev), mode, enabled, rate).Scan(&id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.logActivity(r.Context(), "", "", "system", map[string]any{
		"msg": "notify channel added", "channel_id": id, "kind": req.Kind, "url": maskNotifyURL(req.URL)})
	writeJSON(w, 200, map[string]any{"ok": true, "id": id})
}

func (s *Server) updateNotifyChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	req, err := decode[notifyChannelReq](r)
	if err != nil {
		writeErr(w, 400, "bad request")
		return
	}
	if msg := validateChannelReq(req, false); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	ctx := r.Context()
	var name, kind, rawURL, secret, eventsJSON, minSev, mode string
	var enabled bool
	var rate int
	if err := s.pool.QueryRow(ctx, `
		SELECT name, kind, url, secret, events, min_severity, mode, enabled, rate_per_min
		FROM notify_channels WHERE id=$1`, id).
		Scan(&name, &kind, &rawURL, &secret, &eventsJSON, &minSev, &mode, &enabled, &rate); err != nil {
		writeErr(w, 404, "channel not found")
		return
	}
	if req.Name != "" {
		name = strings.TrimSpace(req.Name)
	}
	// ★ 改地址必须显式表态, 且不接受掩码串。
	if req.ChangeURL {
		if strings.Contains(req.URL, "****") {
			writeErr(w, 400, "refusing to save a masked URL; provide the real webhook address")
			return
		}
		rawURL = strings.TrimSpace(req.URL)
	}
	if req.Secret != "" && !strings.Contains(req.Secret, "****") {
		secret = req.Secret
	}
	if req.Events != nil {
		eventsJSON = string(mustJSON(req.Events))
	}
	if req.MinSeverity != "" {
		minSev = strings.ToLower(req.MinSeverity)
	}
	if req.Mode != "" {
		mode = req.Mode
	}
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	if req.RatePerMin != nil {
		rate = *req.RatePerMin
	}
	if _, err := s.pool.Exec(ctx, `
		UPDATE notify_channels SET name=$2, url=$3, secret=$4, events=$5, min_severity=$6,
		       mode=$7, enabled=$8, rate_per_min=$9, updated_at=now() WHERE id=$1`,
		id, name, rawURL, secret, eventsJSON, minSev, mode, enabled, rate); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) deleteNotifyChannel(w http.ResponseWriter, r *http.Request) {
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM notify_channels WHERE id=$1`, r.PathValue("id"))
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if tag.RowsAffected() == 0 {
		writeErr(w, 404, "channel not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// listNotifyDeliveries: 投递历史。错误已在写入时脱敏, 这里再兜一层。
func (s *Server) listNotifyDeliveries(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	limit := 100
	if v := r.URL.Query().Get("limit"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 && n <= 500 {
			limit = n
		}
	}
	where, args := "", []any{}
	if ch := r.URL.Query().Get("channel_id"); ch != "" {
		where = ` WHERE d.channel_id=$1`
		args = append(args, ch)
	}
	rows, err := s.pool.Query(ctx, `
		SELECT d.id, d.channel_id, c.name, c.kind, c.url, d.status, d.attempts,
		       d.http_status, d.last_error, d.created_at, e.kind, e.title, e.severity
		FROM notify_deliveries d
		JOIN notify_channels c ON c.id=d.channel_id
		JOIN notify_events e ON e.id=d.event_id`+where+`
		ORDER BY d.id DESC LIMIT `+strconv.Itoa(limit), args...)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var id int64
		var chID, chName, kind, rawURL, status, lastErr, evKind, title, sev string
		var attempts, httpStatus int
		var ts time.Time
		if err := rows.Scan(&id, &chID, &chName, &kind, &rawURL, &status, &attempts,
			&httpStatus, &lastErr, &ts, &evKind, &title, &sev); err != nil {
			continue
		}
		out = append(out, map[string]any{
			"id": id, "channel_id": chID, "channel_name": chName, "kind": kind,
			"url": maskNotifyURL(rawURL), "status": status, "attempts": attempts,
			"http_status": httpStatus, "last_error": redactNotifyError(lastErr, rawURL),
			"created_at": ts, "event_kind": evKind, "title": title, "severity": sev,
		})
	}
	writeJSON(w, 200, map[string]any{"items": out, "pending": s.pendingNotifyCount(ctx)})
}

// retryNotifyDelivery: 人工重发。重置 attempts 与租约, 让调度器重新领取。
func (s *Server) retryNotifyDelivery(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid delivery id")
		return
	}
	tag, err := s.pool.Exec(r.Context(), `
		UPDATE notify_deliveries SET status='pending', attempts=0, lease_until=NULL, updated_at=now()
		WHERE id=$1`, id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if tag.RowsAffected() == 0 {
		writeErr(w, 404, "delivery not found")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// testNotifyChannel: 发一条测试消息, 立即返回结果(不等调度器)。
func (s *Server) testNotifyChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ctx := r.Context()
	c, err := s.loadNotifyChannel(ctx, id)
	if err != nil {
		writeErr(w, 404, "channel not found")
		return
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	emitNotifyEvent(ctx, tx, "", "task_done", "", "Mr.Right 通知测试",
		"这是一条来自控制面的测试消息，收到即表示渠道配置正确。", map[string]any{"test": true})
	var jobID int64
	if err := tx.QueryRow(ctx, `
		INSERT INTO notify_deliveries(event_id, channel_id)
		SELECT id, $2 FROM notify_events ORDER BY id DESC LIMIT 1
		RETURNING id`, id).Scan(&jobID); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var e notifyEvent
	if err := tx.QueryRow(ctx, `
		SELECT id, kind, title, body FROM notify_events ORDER BY id DESC LIMIT 1`).
		Scan(&e.ID, &e.Kind, &e.Title, &e.Body); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := tx.Commit(ctx); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.deliverOnce(ctx, c, e, jobID); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": redactNotifyError(err.Error(), c.URL)})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
