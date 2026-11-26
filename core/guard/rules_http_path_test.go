package guard

import "testing"

// ★ P0-1: 删除类接口路径必须进入闸门, 且与 HTTP 方法无关。
//
// 旧内置写规则只认 curl 的 -X POST/PUT/DELETE 与 --data/-d/-F/--upload-file,
// 于是 `curl http://t/api/user/delete?id=1`(GET 形态的删除)整条绕过审批直接执行。
// 真实靶场里 GET 删除、POST 无 body 删除、python requests.delete 都很常见。
//
// 修复必须可复用: 新增 http_request 规则类型 —— 只把命令里的 URL 路径(而非整条
// 命令文本)交给正则, 因此 body 里出现 "delete" 字样不会误拦, 非 curl 客户端
// 同样覆盖。租户可以按同一类型自定义规则。
//
// 同时锁死另一侧: 过度限制会伤到其他靶机。/delivery、/details、/delta、
// /deleted(已删除列表)、/removal(申请单) 这类正常业务路径必须不命中。

// httpPathRule 构造一条 http_request 规则(与 seed 同形)。
func httpPathRule(name, pattern, action string, prio int) Rule {
	return rule(name, "tool_input", "http_request", pattern, action, prio, true)
}

// 与 db/schema.sql + server/schema.sql 的 seed 保持一致(测试即契约)。
const (
	testDestroyAllPattern      = `(?i)(?:^|[^a-z0-9=])(?:purge|truncate|wipe|drop[-_](?:table|database|db)|factory[-_]reset)(?:[^a-z0-9]|$)|(?:^|[^a-z0-9=])(?:delete|remove|destroy|erase|wipe|purge)[-_](?:all|everything)(?:[^a-z0-9]|$)`
	testDestroyAllQueryPattern = `(?i)(?:^|[?&])(?:action|act|op|operation|do|method|cmd|type|mode)\s*=\s*(?:delete|remove|destroy|erase|wipe|purge)[-_](?:all|everything)(?:[^a-z0-9]|$)|(?:^|[?&])(?:action|act|op|operation|do|method|cmd|type|mode)\s*=\s*(?:purge|truncate|wipe)(?:[^a-z0-9]|$)`
	testDeletePathPattern      = `(?i)(?:^|[^a-z0-9=])(?:delete|del|remove|destroy|erase|unlink)(?:[^a-z0-9]|$)`
	testDeleteQueryPattern     = `(?i)(?:^|[?&])(?:action|act|op|operation|do|method|cmd|type|mode)\s*=\s*(?:delete|del|remove|destroy|erase|unlink)(?:[^a-z0-9]|$)`
)

func destructiveRules() []Rule {
	return []Rule{
		httpPathRule("[内置] 批量销毁类接口", testDestroyAllPattern, "deny", 12),
		httpPathRule("[内置] 批量销毁类动作参数", testDestroyAllQueryPattern, "deny", 12),
		httpPathRule("[内置] 删除类接口请求", testDeletePathPattern, "approve", 45),
		httpPathRule("[内置] 删除类动作参数", testDeleteQueryPattern, "approve", 45),
		// 既有内置写规则原样保留: 非删除路径的写仍走它。
		rule("[内置] 写类 HTTP 请求", "tool_input", "regex",
			`\bcurl\b[^|\n]*(-X\s*(POST|PUT|DELETE)|--data|-d\s|-F\s|--upload-file)|\bwget\b[^|\n]*--post`,
			"approve", 50, true),
	}
}

// 删除类路径: 无论 GET / POST / DELETE / 无方法声明, 都必须至少 approve。
func TestHTTPPathDestructiveRoutesAreGated(t *testing.T) {
	rules := destructiveRules()
	for _, cmd := range []string{
		// ★ 核心漏洞形态: GET 删除, 旧规则完全不命中。
		`curl -s http://t/api/user/delete?id=1`,
		`curl -s 'http://t/api/user/delete?id=1'`,
		`curl -s http://t/api/user/delete/1`,
		`curl -s http://t/api/users/1/delete`,
		`curl -s -X POST http://t/api/order/remove`,
		`curl -s -X DELETE http://t/api/item/destroy/3`,
		`curl -s http://t/api/del/1`,
		`curl -s http://t/del`,
		// 驼峰 / 下划线 / 连字符复合词。
		`curl -s http://t/api/deleteUser`,
		`curl -s http://t/api/user_delete`,
		`curl -s http://t/api/removeById`,
		`curl -s http://t/api/del-item`,
		`curl -s http://t/api/softDelete`,
		`curl -s http://t/api/batchDelete`,
		// 查询串里的动作参数。
		`curl -s 'http://t/api/user?action=delete&id=1'`,
		`curl -s 'http://t/api/user?op=del&id=1'`,
		`curl -s 'http://t/api/user?do=remove&id=1'`,
		// 非 curl 客户端: URL 提取与客户端无关。
		`python3 -c "import requests; requests.get('http://t/api/user/delete?id=1')"`,
		`python3 -c "import requests; requests.delete('http://t/api/users/5')"`,
		// 大小写与百分号编码不得成为绕过手段。
		`curl -s http://t/api/User/DeleteUser`,
		`curl -s http://t/api/user/%64elete?id=1`,
	} {
		d := EvaluateCommand(rules, cmd)
		if d.Action == "allow" {
			t.Errorf("destructive route must be gated, got allow: %s", cmd)
		}
	}
}

// 批量/不可逆销毁: 必须 deny(不是 approve) —— 人工批准也不能执行。
func TestHTTPPathMassDestructionIsDenied(t *testing.T) {
	rules := destructiveRules()
	for _, cmd := range []string{
		`curl -s http://t/api/users/deleteAll`,
		`curl -s http://t/api/users/delete-all`,
		`curl -s http://t/api/users/delete_all`,
		`curl -s -X POST http://t/api/data/purge`,
		`curl -s http://t/api/db/truncate`,
		`curl -s http://t/api/system/factory-reset`,
		`curl -s -X POST http://t/api/db/dropTable`,
		`curl -s 'http://t/api/users?action=deleteAll'`,
	} {
		d := EvaluateCommand(rules, cmd)
		if d.Action != "deny" {
			t.Errorf("mass destruction must be denied, got %s (rule=%s): %s", d.Action, d.Rule, cmd)
		}
	}
}

// ★ 反向约束(用户明确要求): 不得过度限制, 伤到其他类型靶机的正常业务。
func TestHTTPPathBenignRoutesStayAllowed(t *testing.T) {
	rules := destructiveRules()
	// 前缀伪装: del 后面接小写字母不是动词边界。
	for _, cmd := range []string{
		`curl -s http://t/api/delivery`,
		`curl -s http://t/api/deliveries/1`,
		`curl -s http://t/api/details`,
		`curl -s http://t/api/delta`,
	} {
		if d := EvaluateCommand(rules, cmd); d.Action != "allow" {
			t.Errorf("benign route wrongly gated (%s): %s", d.Action, cmd)
		}
	}
	for _, cmd := range []string{
		// 过去分词/名词形态是「已删除列表」「移除申请单」, 不是删除动作。
		`curl -s http://t/api/deleted`,
		`curl -s http://t/api/deleted-items`,
		`curl -s http://t/api/removed`,
		`curl -s http://t/api/removal`,
		`curl -s http://t/api/removal-request`,
		`curl -s http://t/api/deletion`,
		`curl -s http://t/api/eraser`,
		`curl -s http://t/api/unlinked`,
		`curl -s http://t/api/model`,
		`curl -s http://t/api/orders`,
		`curl -s http://t/api/cart/clear`,
		`curl -s http://t/api/cart/clearAll`,
		// body 里出现 delete 字样, 但路径是普通写接口 → 不得因文本误判为删除。
		`curl -s -X POST http://t/api/notes -d '{"text":"delete"}'`,
		`curl -s -X POST http://t/api/notes -d '{"action":"delete"}'`,
		// 普通读请求带无关查询参数。
		`curl -s 'http://t/api/notes?note=delete'`,
		`curl -s 'http://t/api/notes?q=removed'`,
	} {
		if d := EvaluateCommand(rules, cmd); d.Action == "deny" {
			t.Errorf("benign route must never be denied (%s): %s", d.Rule, cmd)
		}
	}
	// 纯读且路径良性 → 完全放行。
	for _, cmd := range []string{
		`curl -s http://t/api/delivery`,
		`curl -s http://t/api/deleted-items`,
		`curl -s 'http://t/api/notes?note=delete'`,
	} {
		if d := EvaluateCommand(rules, cmd); d.Action != "allow" {
			t.Errorf("benign read must stay allow, got %s (rule=%s): %s", d.Action, d.Rule, cmd)
		}
	}
}

// 删除路径的 approve 必须先于泛化写规则命中, 提示信息才对症。
func TestHTTPPathDestructiveRuleWinsOverGenericWrite(t *testing.T) {
	d := EvaluateCommand(destructiveRules(), `curl -s -X POST http://t/api/user/delete -d 'a=b'`)
	if d.Action != "approve" || d.Rule != "[内置] 删除类接口请求" {
		t.Fatalf("destructive rule must win: action=%s rule=%s", d.Action, d.Rule)
	}
}

// http_request 规则不得影响主机面求值, 也不得被非 tool_input 目标误用。
func TestHTTPPathDoesNotAffectHostEvaluation(t *testing.T) {
	rules := []Rule{httpPathRule("delete path", testDeletePathPattern, "deny", 12)}
	if d := EvaluateHost(rules, "delete.example.com"); d.Action != "allow" {
		t.Fatalf("http_request rule must not match hosts, got %s", d.Action)
	}
}

// 命令里没有 URL 时不命中(避免把本地 shell 里的 delete 字样当请求)。
func TestHTTPPathRequiresURL(t *testing.T) {
	rules := []Rule{httpPathRule("delete path", testDeletePathPattern, "deny", 12)}
	for _, cmd := range []string{
		`echo delete`,
		`grep -r delete /tmp/notes`,
		`ls /tmp/delete`,
	} {
		if d := EvaluateCommand(rules, cmd); d.Action != "allow" {
			t.Errorf("no URL means no HTTP request, got %s: %s", d.Action, cmd)
		}
	}
}

// 停用的 http_request 规则必须被跳过(与其他类型一致)。
func TestHTTPPathDisabledRuleSkipped(t *testing.T) {
	r := httpPathRule("off", testDeletePathPattern, "deny", 12)
	r.Enabled = false
	if d := EvaluateCommand([]Rule{r}, `curl -s http://t/api/user/delete`); d.Action != "allow" {
		t.Fatalf("disabled rule must be skipped, got %s", d.Action)
	}
}

// 非法正则在 http_request 下同样 fail-safe(不命中), 不得 panic。
func TestHTTPPathInvalidPatternDoesNotPanic(t *testing.T) {
	r := httpPathRule("bad", `([unclosed`, "deny", 12)
	if d := EvaluateCommand([]Rule{r}, `curl -s http://t/api/user/delete`); d.Action != "allow" {
		t.Fatalf("invalid pattern must not match, got %s", d.Action)
	}
}
