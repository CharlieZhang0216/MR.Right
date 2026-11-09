package server

import (
	"net/http"
	"sync"
	"time"
)

// SSEHub: 任务活动流广播。publish(taskID) 通知订阅者拉增量。
type SSEHub struct {
	mu   sync.Mutex
	subs map[string]map[chan string]struct{} // taskID -> subscribers
}

func NewSSEHub() *SSEHub {
	return &SSEHub{subs: map[string]map[chan string]struct{}{}}
}

func (h *SSEHub) run() {} // hub 无需后台协程, publish 直接扇出

func (h *SSEHub) subscribe(taskID string) chan string {
	ch := make(chan string, 16)
	h.mu.Lock()
	if h.subs[taskID] == nil {
		h.subs[taskID] = map[chan string]struct{}{}
	}
	h.subs[taskID][ch] = struct{}{}
	h.mu.Unlock()
	return ch
}

func (h *SSEHub) unsubscribe(taskID string, ch chan string) {
	h.mu.Lock()
	if m := h.subs[taskID]; m != nil {
		delete(m, ch)
		if len(m) == 0 {
			delete(h.subs, taskID)
		}
	}
	h.mu.Unlock()
	close(ch)
}

func (h *SSEHub) publish(taskID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs[taskID] {
		select {
		case ch <- "tick":
		default: // 慢消费者: 合并信号
		}
	}
}

// streamTask: GET /api/stream/{id}?after=SEQ —— 增量拉 activity + 实时推送信号。
func (s *Server) streamTask(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch := s.sseHub.subscribe(taskID)
	defer s.sseHub.unsubscribe(taskID, ch)

	after := int64(0)
	if v := r.URL.Query().Get("after"); v != "" {
		after = atoi64(v)
	}

	send := func() {
		rows, err := s.pool.Query(r.Context(),
			`SELECT id, intent_id, kind, payload, created_at FROM activity WHERE task_id=$1 AND id>$2 ORDER BY id`,
			taskID, after)
		if err != nil {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var id int64
			var intentID, kind string
			var payload []byte
			var ts time.Time
			if err := rows.Scan(&id, &intentID, &kind, &payload, &ts); err != nil {
				continue
			}
			after = id
			writeSSE(w, "activity", map[string]any{
				"id": id, "intent_id": intentID, "kind": kind,
				"payload": jsonRaw(payload), "ts": ts.UnixMilli(),
			})
		}
		var status string
		_ = s.pool.QueryRow(r.Context(), `SELECT status FROM tasks WHERE id=$1`, taskID).Scan(&status)
		writeSSE(w, "task", map[string]any{"status": status})
		flusher.Flush()
	}

	send() // 首帧: 补历史

	heartbeat := time.NewTicker(25 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ch:
			send()
		case <-heartbeat.C:
			writeSSE(w, "ping", map[string]any{"t": time.Now().Unix()})
			flusher.Flush()
		}
	}
}
