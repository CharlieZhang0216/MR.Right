package server

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ★ P2-8: 活动流的服务端筛选 / 关键字检索 / 时间窗口。
//
// 为什么必须放服务端(与 P1-3 流量检索同一条诚实性理由): 活动流默认只回
// 最近 500 条, 而一个极限任务的 plan/tool_call/observation 动辄上万条。
// 前端在已加载窗口里做子串过滤时, 窗口外的事件根本不存在 —— 用户搜
// 「sqlmap」搜不到会误判「worker 没跑过这条命令」。检索必须扫全量。
//
// 设计约束(沿用 traffic_search.go 的既有约定):
//   - 参数一律参数化绑定, 绝不拼接用户输入;
//   - 非法参数显式 400, 不静默忽略(否则用户以为筛了);
//   - kind 不做封闭白名单: runner 可以上报新 kind, 平台不得吞掉未知类型
//     (与前端 evidenceGroups 保留未知角色同一哲学), 只做字符集校验;
//   - 聚合口径: total 永远是任务全量, matched 是筛选命中数, 两者分开回传,
//     不得用窗口行数冒充命中数。

// activityFilter 是一次活动查询的筛选条件(全部可选, 可组合)。
type activityFilter struct {
	TaskID string
	After  int64  // id 水位: SSE 补帧/增量拉取用, 只回 id > after
	Before int64  // id 上界(不含): 「加载更早」向旧翻页用; 0 = 未设
	Kind   string // 精确 kind
	Q      string // 关键字: payload 全文 ILIKE
	Since  *time.Time
	Until  *time.Time
	Limit  int // 默认 500, 上限 2000
}

// parseActivityFilter 解析并校验查询参数。任何非法取值都返回错误,
// 由调用方转成 400 —— 不静默丢弃。
func parseActivityFilter(get func(string) string) (activityFilter, error) {
	f := activityFilter{
		TaskID: get("task_id"),
		Kind:   strings.TrimSpace(get("kind")),
		Q:      strings.TrimSpace(get("q")),
		Limit:  500,
	}
	for _, b := range []struct {
		key string
		dst *int64
	}{{"after", &f.After}, {"before", &f.Before}} {
		if v := get(b.key); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return f, fmt.Errorf("%s must be a non-negative integer", b.key)
			}
			*b.dst = n
		}
	}
	if f.After > 0 && f.Before > 0 && f.After >= f.Before {
		return f, fmt.Errorf("after must be less than before")
	}
	if f.Kind != "" && !validActivityKind(f.Kind) {
		return f, fmt.Errorf("kind must contain only letters, digits, underscore or hyphen")
	}
	if len(f.Q) > 200 {
		return f, fmt.Errorf("q must be at most 200 characters")
	}
	for _, b := range []struct {
		key string
		dst **time.Time
	}{{"since", &f.Since}, {"until", &f.Until}} {
		if v := get(b.key); v != "" {
			ts, err := time.Parse(time.RFC3339, v)
			if err != nil {
				return f, fmt.Errorf("%s must be an RFC3339 timestamp", b.key)
			}
			*b.dst = &ts
		}
	}
	if f.Since != nil && f.Until != nil && !f.Since.Before(*f.Until) {
		return f, fmt.Errorf("since must be before until")
	}
	if v := get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n <= 0 {
			return f, fmt.Errorf("limit must be a positive integer")
		}
		if n > 2000 {
			n = 2000
		}
		f.Limit = n
	}
	return f, nil
}

// validActivityKind 只做字符集校验, 不做封闭枚举 —— 后端/runner 新增 kind
// 时前端与查询自动跟随, 不存在「平台吞掉未知事件类型」的面。
func validActivityKind(s string) bool {
	if len(s) > 40 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// buildActivityWhere 生成筛选子句与绑定参数。
// n0 是已占用参数个数(task_id 等前置条件), 返回的子句以 " AND" 开头。
// 全部走 $n 绑定, 无字符串拼接用户输入。
func buildActivityWhere(f activityFilter, n0 int) (string, []any) {
	var sb strings.Builder
	var args []any
	next := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(n0+len(args))
	}
	if f.After > 0 {
		sb.WriteString(" AND id > " + next(f.After))
	}
	if f.Before > 0 {
		sb.WriteString(" AND id < " + next(f.Before))
	}
	if f.Kind != "" {
		sb.WriteString(" AND kind = " + next(f.Kind))
	}
	if f.Q != "" {
		// payload 是 jsonb, ::text 后 ILIKE 子串。对短词同样正确;
		// 语义与前端窗口过滤一致, 但覆盖全量而非窗口。
		sb.WriteString(" AND payload::text ILIKE '%' || " + next(f.Q) + " || '%'")
	}
	if f.Since != nil {
		sb.WriteString(" AND created_at >= " + next(*f.Since))
	}
	if f.Until != nil {
		sb.WriteString(" AND created_at < " + next(*f.Until))
	}
	return sb.String(), args
}
