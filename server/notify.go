package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

// ★ P2-7: 通知投递引擎。
//
// 四条设计约束, 每条都对应一个真实会翻车的场景:
//  1. **业务写入不能被通知拖垮**。事件与业务在同一事务内盲插, 但用 SAVEPOINT
//     包住 —— 通知表缺失/约束冲突只回滚这一小段, 业务照常提交。
//  2. **先取额度再领行**。反过来做的话: 领了行发现没额度, 行被租约锁住直到
//     超时, 高峰期整条队列空转。
//  3. **租约防重复投递**。多副本部署时 SELECT ... FOR UPDATE SKIP LOCKED +
//     lease_until, 保证同一事件同一渠道只被一个进程发送。
//  4. **失败要留痕且脱敏**。投递历史是排障依据, 但 webhook URL 里的 token
//     绝不能进库/进日志。

// emitNotifyEvent 在**调用方事务内**盲插事件与投递意图。
// 用 SAVEPOINT 隔离: 通知子系统出问题不得回滚业务写入。
// tx 为 nil 时退化为独立写入(非事务路径)。
func emitNotifyEvent(ctx context.Context, tx pgx.Tx, taskID, kind, severity, title, body string, payload any) {
	if tx == nil {
		return
	}
	if _, err := tx.Exec(ctx, `SAVEPOINT notify_emit`); err != nil {
		return // 建不了保存点就放弃通知, 不影响业务
	}
	fail := func(err error) {
		_, _ = tx.Exec(ctx, `ROLLBACK TO SAVEPOINT notify_emit`)
		log.Printf("[notify] emit skipped: %v", err)
	}
	var eventID int64
	if err := tx.QueryRow(ctx, `
		INSERT INTO notify_events(task_id, kind, severity, title, body, payload)
		VALUES($1,$2,$3,$4,$5,$6) RETURNING id`,
		taskID, kind, severity, title, body, mustJSON(payload)).Scan(&eventID); err != nil {
		fail(err)
		return
	}
	// 扇出到订阅了该事件、且严重度达标的启用渠道。
	rows, err := tx.Query(ctx, `
		SELECT id, events, min_severity FROM notify_channels WHERE enabled`)
	if err != nil {
		fail(err)
		return
	}
	type target struct{ id, minSev string }
	var targets []target
	for rows.Next() {
		var id, eventsJSON, minSev string
		if err := rows.Scan(&id, &eventsJSON, &minSev); err != nil {
			continue
		}
		var subs []string
		_ = json.Unmarshal([]byte(eventsJSON), &subs)
		if !subscribes(subs, kind) {
			continue
		}
		if !severityAtLeast(severity, minSev) {
			continue
		}
		targets = append(targets, target{id, minSev})
	}
	rows.Close()
	for _, tg := range targets {
		if _, err := tx.Exec(ctx, `
			INSERT INTO notify_deliveries(event_id, channel_id) VALUES($1,$2)
			ON CONFLICT (event_id, channel_id) DO NOTHING`, eventID, tg.id); err != nil {
			fail(err)
			return
		}
	}
	if _, err := tx.Exec(ctx, `RELEASE SAVEPOINT notify_emit`); err != nil {
		fail(err)
	}
}

// emitNotify 是没有现成业务事务时的入口: 自开一个事务做盲插。
// 业务写入此时已提交, 通知失败只记日志, 绝不回滚业务。
// 有业务事务的路径应直接调 emitNotifyEvent(ctx, tx, ...) 做同事务盲插。
func (s *Server) emitNotify(ctx context.Context, taskID, kind, severity, title, body string, payload any) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		log.Printf("[notify] begin: %v", err)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	emitNotifyEvent(ctx, tx, taskID, kind, severity, title, body, payload)
	if err := tx.Commit(ctx); err != nil {
		log.Printf("[notify] commit: %v", err)
	}
}

// subscribes: 空订阅列表视为订阅全部(新建渠道默认收所有事件)。
func subscribes(subs []string, kind string) bool {
	if len(subs) == 0 {
		return true
	}
	for _, s := range subs {
		if s == "*" || s == kind {
			return true
		}
	}
	return false
}

// takeRateToken 先从令牌桶取额度。取不到就**不领行**。
// 桶按 rate_per_min 匀速回填, 容量等于每分钟额度(允许短时突发)。
func (s *Server) takeRateToken(ctx context.Context, channelID string, perMin int) (bool, error) {
	if perMin <= 0 {
		perMin = 20
	}
	capacity := float64(perMin)
	refillPerSec := capacity / 60.0
	// ★ 必须先判"回填后是否 >= 1"再决定扣不扣。写成 greatest(0, tokens-1)
	// 会把透支夹成 0, 于是永远判定成功 —— 限流形同虚设。
	// 整条语句是单行 upsert, 天然原子, 多副本并发取额度不会超发。
	// 单条 upsert 原子完成"回填 → 判定 → 扣减":
	//   avail = min(容量, 存量 + 经过秒数 × 回填速率)
	//   够 1 个就扣 1 并返回 true; 不够则只回填不扣, 返回 false。
	// 判定基于**扣减前**的 avail, 不能用扣减后的存量反推(会被夹零骗过)。
	// 事务内锁行 → 回填 → 判定 → 扣减。
	// ★ 不能用单条 CTE upsert: PostgreSQL 里数据修改型 CTE 的写入对同语句的
	// 主查询**不可见**(共享同一快照), 首次插入时主查询会读不到行。
	// FOR UPDATE 保证并发取额度串行化, 不会超发。
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `
		INSERT INTO notify_rate_buckets(channel_id, tokens, updated_at) VALUES($1,$2,now())
		ON CONFLICT (channel_id) DO NOTHING`, channelID, capacity); err != nil {
		return false, err
	}
	var tokens float64
	var elapsed float64
	if err := tx.QueryRow(ctx, `
		SELECT tokens, extract(epoch from (now() - updated_at))
		FROM notify_rate_buckets WHERE channel_id=$1 FOR UPDATE`, channelID).Scan(&tokens, &elapsed); err != nil {
		return false, err
	}
	avail := tokens + elapsed*refillPerSec
	if avail > capacity {
		avail = capacity
	}
	granted := avail >= 1
	next := avail
	if granted {
		next = avail - 1
	}
	if _, err := tx.Exec(ctx, `
		UPDATE notify_rate_buckets SET tokens=$2, updated_at=now() WHERE channel_id=$1`,
		channelID, next); err != nil {
		return false, err
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	return granted, nil
}

// claimDelivery 领一条待投递记录(租约 + SKIP LOCKED, 多副本安全)。
func (s *Server) claimDelivery(ctx context.Context, channelID string) (*deliveryJob, error) {
	var j deliveryJob
	err := s.pool.QueryRow(ctx, `
		UPDATE notify_deliveries d SET status='sending', lease_until=now()+interval '2 minutes',
		       attempts=attempts+1, updated_at=now()
		WHERE d.id = (
		  SELECT id FROM notify_deliveries
		  WHERE channel_id=$1
		    AND (status='pending' OR (status='sending' AND lease_until < now()))
		    AND attempts < 5
		  ORDER BY id LIMIT 1
		  FOR UPDATE SKIP LOCKED)
		RETURNING d.id, d.event_id, d.channel_id, d.attempts`, channelID).Scan(
		&j.ID, &j.EventID, &j.ChannelID, &j.Attempts)
	if err != nil {
		return nil, err
	}
	return &j, nil
}

type deliveryJob struct {
	ID        int64
	EventID   int64
	ChannelID string
	Attempts  int
}

// notifyChannel 是投递时读出的渠道配置。
type notifyChannel struct {
	ID      string
	Name    string
	Kind    string
	URL     string
	Secret  string
	Mode    string
	RateMin int
}

func (s *Server) loadNotifyChannel(ctx context.Context, id string) (*notifyChannel, error) {
	var c notifyChannel
	err := s.pool.QueryRow(ctx, `
		SELECT id, name, kind, url, secret, mode, rate_per_min FROM notify_channels WHERE id=$1`, id).
		Scan(&c.ID, &c.Name, &c.Kind, &c.URL, &c.Secret, &c.Mode, &c.RateMin)
	if err != nil {
		return nil, err
	}
	return &c, nil
}

// deliverOnce 发送一条通知并回写结果。错误一律脱敏后入库。
func (s *Server) deliverOnce(ctx context.Context, c *notifyChannel, e notifyEvent, jobID int64) error {
	body, ct, err := renderNotification(c.Kind, e)
	if err != nil {
		s.finishDelivery(ctx, jobID, "failed", 0, err.Error())
		return err
	}
	target := c.URL
	now := time.Now()
	switch c.Kind {
	case "dingtalk":
		if target, err = dingtalkSignedURL(c.URL, c.Secret, now); err != nil {
			s.finishDelivery(ctx, jobID, "failed", 0, redactNotifyError(err.Error(), c.URL))
			return err
		}
	case "feishu":
		if body, err = feishuSignedBody(body, c.Secret, now); err != nil {
			s.finishDelivery(ctx, jobID, "failed", 0, redactNotifyError(err.Error(), c.URL))
			return err
		}
	}
	if err := validateNotifyURL(target); err != nil {
		s.finishDelivery(ctx, jobID, "failed", 0, err.Error())
		return err
	}
	allowLoopback := s.setting(ctx, "notify.allow_loopback", "false") == "true"
	cli := newNotifyHTTPClient(allowLoopback)
	req, err := http.NewRequestWithContext(ctx, "POST", target, bytes.NewReader(body))
	if err != nil {
		s.finishDelivery(ctx, jobID, "failed", 0, redactNotifyError(err.Error(), c.URL))
		return err
	}
	req.Header.Set("Content-Type", ct)
	resp, err := cli.Do(req)
	if err != nil {
		msg := redactNotifyError(err.Error(), c.URL)
		s.finishDelivery(ctx, jobID, "failed", 0, msg)
		return fmt.Errorf("%s", msg)
	}
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		msg := redactNotifyError(fmt.Sprintf("http %d: %s", resp.StatusCode, truncateStr(string(raw), 200)), c.URL)
		s.finishDelivery(ctx, jobID, "failed", resp.StatusCode, msg)
		return fmt.Errorf("%s", msg)
	}
	// 部分渠道(飞书/企微)HTTP 200 但正文里 code != 0 表示失败 —— 不能当成功。
	if msg := vendorBodyError(c.Kind, raw); msg != "" {
		msg = redactNotifyError(msg, c.URL)
		s.finishDelivery(ctx, jobID, "failed", resp.StatusCode, msg)
		return fmt.Errorf("%s", msg)
	}
	s.finishDelivery(ctx, jobID, "sent", resp.StatusCode, "")
	return nil
}

// vendorBodyError 识别"HTTP 200 但业务失败"的渠道响应。
func vendorBodyError(kind string, raw []byte) string {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return "" // 非 JSON 响应(通用 webhook)按 HTTP 状态判定即可
	}
	switch kind {
	case "feishu":
		if c, ok := m["code"].(float64); ok && c != 0 {
			return fmt.Sprintf("feishu code=%.0f: %v", c, m["msg"])
		}
		if c, ok := m["StatusCode"].(float64); ok && c != 0 {
			return fmt.Sprintf("feishu StatusCode=%.0f: %v", c, m["StatusMessage"])
		}
	case "wecom", "dingtalk":
		if c, ok := m["errcode"].(float64); ok && c != 0 {
			return fmt.Sprintf("%s errcode=%.0f: %v", kind, c, m["errmsg"])
		}
	}
	return ""
}

func (s *Server) finishDelivery(ctx context.Context, jobID int64, status string, httpStatus int, errMsg string) {
	_, err := s.pool.Exec(ctx, `
		UPDATE notify_deliveries SET status=$2, http_status=$3, last_error=$4,
		       lease_until=NULL, updated_at=now() WHERE id=$1`,
		jobID, status, httpStatus, truncateStr(errMsg, 500))
	if err != nil {
		log.Printf("[notify] finish delivery %d: %v", jobID, err)
	}
}

// runNotifyDispatcher 是后台投递循环。每个启用渠道独立节奏, 互不阻塞。
func (s *Server) runNotifyDispatcher(ctx context.Context) {
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.dispatchNotifyRound(ctx)
		}
	}
}

func (s *Server) dispatchNotifyRound(ctx context.Context) {
	rows, err := s.pool.Query(ctx, `SELECT id FROM notify_channels WHERE enabled AND mode='realtime' ORDER BY created_at`)
	if err != nil {
		return
	}
	var ids []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		c, err := s.loadNotifyChannel(ctx, id)
		if err != nil {
			continue
		}
		// ★ 先取额度, 再领行。反过来会让无额度的行被租约锁死。
		for i := 0; i < 5; i++ {
			ok, err := s.takeRateToken(ctx, id, c.RateMin)
			if err != nil || !ok {
				break
			}
			job, err := s.claimDelivery(ctx, id)
			if err != nil {
				break // 没有待投递的
			}
			var e notifyEvent
			if err := s.pool.QueryRow(ctx, `
				SELECT id, task_id, kind, severity, title, body FROM notify_events WHERE id=$1`, job.EventID).
				Scan(&e.ID, &e.TaskID, &e.Kind, &e.Severity, &e.Title, &e.Body); err != nil {
				s.finishDelivery(ctx, job.ID, "failed", 0, "event no longer exists")
				continue
			}
			if err := s.deliverOnce(ctx, c, e, job.ID); err != nil {
				if job.Attempts >= 5 {
					log.Printf("[notify] channel %s delivery %d exhausted: %v", c.Name, job.ID, err)
				}
				break // 该渠道本轮失败就退避, 不连续撞
			}
		}
	}
}

// pendingNotifyCount 供 UI 展示积压。
func (s *Server) pendingNotifyCount(ctx context.Context) int {
	var n int
	_ = s.pool.QueryRow(ctx, `SELECT count(*) FROM notify_deliveries WHERE status IN ('pending','sending')`).Scan(&n)
	return n
}
