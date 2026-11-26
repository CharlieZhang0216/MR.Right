package server

import (
	"context"
	"fmt"
	"strconv"
	"strings"
)

// ★ P1-3: 流量留痕的服务端检索/筛选/排序。
//
// 为什么必须放服务端: 明细窗口默认只有最近 300 条, 而一个极限任务动辄上万条
// 请求。前端在窗口里做子串过滤时, 窗口外的记录根本不存在 —— 用户搜不到会
// 误判「没有这条流量」, 这是诚实性问题。检索必须扫全量。
//
// 设计约束:
//   - 参数一律参数化绑定, 排序列走白名单映射, 绝不拼接用户输入;
//   - 非法参数显式 400, 不静默忽略(否则用户以为筛了/排了);
//   - 内容检索能力不可用时显式报错, 绝不退化成空集。

// trafficSortColumns 是排序白名单: 用户值 → 固定 SQL 表达式。
// 不在表里的值一律拒绝, 因此不存在注入面。
var trafficSortColumns = map[string]string{
	"ts":       "id", // bigserial 单调递增, 等价时间序且可用索引
	"status":   "status_code",
	"resp_len": "length(resp_body)",
}

// trafficFilter 是一次流量查询的筛选条件(全部可选, 可组合)。
type trafficFilter struct {
	TaskID string
	Q      string // 内容检索: url + req_body + resp_body
	Path   string // url 子串
	Status string // 精确码(如 404) 或桶(2xx/3xx/4xx/5xx)
	MinLen int    // 响应体长度下界(-1 = 未设)
	MaxLen int    // 响应体长度上界(-1 = 未设)
	Sort   string // ts | status | resp_len
	Order  string // asc | desc
}

// parseTrafficFilter 解析并校验查询参数。任何非法取值都返回错误,
// 由调用方转成 400 —— 不静默丢弃。
func parseTrafficFilter(get func(string) string) (trafficFilter, error) {
	f := trafficFilter{
		TaskID: get("task_id"),
		Q:      strings.TrimSpace(get("q")),
		Path:   strings.TrimSpace(get("path")),
		Status: strings.TrimSpace(get("status")),
		MinLen: -1, MaxLen: -1,
		Sort: "ts", Order: "desc",
	}
	if v := get("sort"); v != "" {
		if _, ok := trafficSortColumns[v]; !ok {
			return f, fmt.Errorf("sort must be one of ts, status, resp_len")
		}
		f.Sort = v
	}
	if v := get("order"); v != "" {
		if v != "asc" && v != "desc" {
			return f, fmt.Errorf("order must be asc or desc")
		}
		f.Order = v
	}
	if f.Status != "" {
		if !validTrafficStatus(f.Status) {
			return f, fmt.Errorf("status must be a 3-digit code or a bucket like 2xx")
		}
	}
	for _, b := range []struct {
		key string
		dst *int
	}{{"min_len", &f.MinLen}, {"max_len", &f.MaxLen}} {
		if v := get(b.key); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 {
				return f, fmt.Errorf("%s must be a non-negative integer", b.key)
			}
			*b.dst = n
		}
	}
	if f.MinLen >= 0 && f.MaxLen >= 0 && f.MinLen > f.MaxLen {
		return f, fmt.Errorf("min_len must not exceed max_len")
	}
	return f, nil
}

// validTrafficStatus 接受精确三位码或 Nxx 桶。其余一律拒绝。
func validTrafficStatus(s string) bool {
	if len(s) != 3 {
		return false
	}
	if s[1] == 'x' && s[2] == 'x' {
		return s[0] >= '1' && s[0] <= '5'
	}
	for i := 0; i < 3; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s[0] >= '1' && s[0] <= '5'
}

// buildTrafficWhere 生成筛选子句与绑定参数。
// n0 是已占用参数个数(task_id 等前置条件), 返回的子句以 " AND" 开头。
//
// ★ 全部走 $n 绑定; 唯一的字符串拼接是列名, 而列名来自白名单常量。
func buildTrafficWhere(f trafficFilter, n0 int) (string, []any) {
	var sb strings.Builder
	var args []any
	next := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(n0+len(args))
	}
	if f.Q != "" {
		p := next(f.Q)
		// ILIKE 子串: 对短词(<3 字符, trigram 索引无法覆盖)同样正确。
		// 长词由 pg_trgm GIN 索引加速(见 schema 迁移), 语义完全一致 ——
		// 索引只是加速手段, 不改变匹配语义, 因此不存在「有索引/没索引结果不同」。
		sb.WriteString(" AND (url ILIKE '%' || " + p + " || '%' OR req_body ILIKE '%' || " + p +
			" || '%' OR resp_body ILIKE '%' || " + p + " || '%')")
	}
	if f.Path != "" {
		sb.WriteString(" AND url ILIKE '%' || " + next(f.Path) + " || '%'")
	}
	if f.Status != "" {
		if strings.HasSuffix(f.Status, "xx") {
			lo, _ := strconv.Atoi(f.Status[:1])
			sb.WriteString(" AND status_code >= " + next(lo*100) + " AND status_code < " + next((lo+1)*100))
		} else {
			n, _ := strconv.Atoi(f.Status)
			sb.WriteString(" AND status_code = " + next(n))
		}
	}
	if f.MinLen >= 0 {
		sb.WriteString(" AND length(resp_body) >= " + next(f.MinLen))
	}
	if f.MaxLen >= 0 {
		sb.WriteString(" AND length(resp_body) <= " + next(f.MaxLen))
	}
	return sb.String(), args
}

// trafficOrderBy 返回排序子句(白名单映射, 无注入面)。
// id 作为次级键保证同值时顺序稳定, 翻页不重不漏。
func trafficOrderBy(f trafficFilter) string {
	col := trafficSortColumns[f.Sort]
	dir := "DESC"
	if f.Order == "asc" {
		dir = "ASC"
	}
	return " ORDER BY " + col + " " + dir + ", id " + dir
}

// trafficSearchAvailable 报告内容检索是否真的可用。
//
// 为什么需要显式探测: 检索依赖 resp_body/req_body 列存在。若迁移没跑成
// (权限不足、旧库), 静默返回空集会让用户以为「目标没返回过这个内容」——
// 那是把平台缺陷伪装成测试结论。宁可报错。
func (s *Server) trafficSearchAvailable(ctx context.Context) bool {
	if s.trafficSearchBroken {
		return false
	}
	var ok bool
	err := s.pool.QueryRow(ctx, `
		SELECT count(*) = 2 FROM information_schema.columns
		WHERE table_schema = current_schema() AND table_name = 'traffic'
		  AND column_name IN ('req_body','resp_body')`).Scan(&ok)
	return err == nil && ok
}
