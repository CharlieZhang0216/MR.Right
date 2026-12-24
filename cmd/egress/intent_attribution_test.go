package main

// intent_attribution_test.go —— 代理身份携带 intent 的解析与上报契约。
// 格式: user = "taskID.intentID"(intent 可选)。taskID 是 UUID(无点),
// 首个 '.' 分隔; 授权仍只按 taskID 查 scope —— intent 后缀不扩权。
// 真实任务观察(ea01534a): 双 worker 并行时服务端时间窗归属把全部流量
// 记给一个意图; 正解是数据面身份显式携带 intent, 留痕直接归属。

import (
	"encoding/base64"
	"net/http/httptest"
	"testing"
)

func TestVerifyCredIntentSuffix(t *testing.T) {
	p := newTestProxy(nil, []string{"192.0.2.1"})
	// 无后缀: 兼容旧格式, intent 为空
	c := p.verifyCred(testTaskID, testToken)
	if !c.ok || c.taskID != testTaskID || c.intentID != "" {
		t.Fatalf("plain cred: %+v", c)
	}
	// 带 intent 后缀: 授权按 taskID, intent 透传
	c = p.verifyCred(testTaskID+".intent-777", testToken)
	if !c.ok || c.taskID != testTaskID || c.intentID != "intent-777" {
		t.Fatalf("intent suffix must parse without expanding scope: %+v", c)
	}
	// intent 后缀不能救活非法任务
	if c := p.verifyCred("task-not-running.intent-777", testToken); c.ok {
		t.Fatal("intent suffix must not authorize an unknown task")
	}
	// 错 token 仍拒
	if c := p.verifyCred(testTaskID+".intent-777", "wrong"); c.ok {
		t.Fatal("wrong token must stay rejected")
	}
	// 空 intent 后缀("task.")→ 当作无 intent, 不产生空串噪声
	c = p.verifyCred(testTaskID+".", testToken)
	if !c.ok || c.intentID != "" {
		t.Fatalf("empty suffix: %+v", c)
	}
	// intent 自身含点(UUID 无点, 但保守取首个 '.' 后全部): 保留原样交服务端校验
	c = p.verifyCred(testTaskID+".a.b", testToken)
	if !c.ok || c.intentID != "a.b" {
		t.Fatalf("multi-dot intent must pass through for server-side validation: %+v", c)
	}
}

func TestCredFromRequestIntentSuffix(t *testing.T) {
	p := newTestProxy(nil, []string{"192.0.2.1"})
	r := httptest.NewRequest("GET", "http://192.0.2.1/", nil)
	auth := base64.StdEncoding.EncodeToString([]byte(testTaskID + ".intent-42:" + testToken))
	r.Header.Set("Proxy-Authorization", "Basic "+auth)
	c := p.credFromRequest(r)
	if !c.ok || c.taskID != testTaskID || c.intentID != "intent-42" {
		t.Fatalf("http proxy cred: %+v", c)
	}
}

func TestTrafficReportCarriesIntent(t *testing.T) {
	p, reports := authContextTestReporter(t)
	p.taskScopes = []taskScope{{taskID: testTaskID, entries: nil}}
	cred := proxyCred{taskID: testTaskID, intentID: "intent-42", ok: true}
	r := httptest.NewRequest("GET", "http://target.test/x", nil)
	p.reportTraffic(r, cred, "target.test", 200, false, "", nil, nil, 0, 0)
	rep := authContextTestReceive(t, reports)
	if rep.IntentID != "intent-42" {
		t.Fatalf("report must carry authenticated intent, got %q", rep.IntentID)
	}
	// 未认证流量不得携带 intent(与 task 归属同口径)
	p.reportTraffic(r, proxyCred{}, "target.test", 0, true, "denied", nil, nil, 0, 0)
	rep = authContextTestReceive(t, reports)
	if rep.IntentID != "" || rep.TaskID != "" {
		t.Fatalf("unverified report must stay unattributed: %+v", rep)
	}
}