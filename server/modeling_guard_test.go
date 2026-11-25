package server

import (
	"strings"
	"testing"

	"github.com/charliezhang0216/mr.right/core/guard"
)

func TestModelingGuardLiteralLogin(t *testing.T) {
	commands := []string{
		`curl -q -X POST https://target.test/login -d 'username=alice&password=secret'`,
		`curl --disable --request POST https://target.test/auth/login --data 'u=alice&p=secret'`,
		`curl -q -s -S -i -f -X POST http://target.test:8080/api/login -d 'email=alice%40example.test&password=secret'`,
		`curl -q --silent --show-error --include --fail https://target.test/api/auth/login --data-urlencode username=alice --data-urlencode password=secret`,
		`curl -q -X POST 'https://target.test/auth/login' --data-urlencode 'username=alice@example.test' --data-urlencode 'password=literal&secret' --data-urlencode '_csrf=token'`,
		`curl -q -X POST https://target.test/login -H 'Content-Type: application/json' --data-raw '{"username":"alice","password":"secret"}'`,
		`curl -q --header 'content-type: application/x-www-form-urlencoded' -d username=alice -d password=secret https://target.test/api/login`,
		`curl -q https://target.test/login --data-raw 'username=alice&password=secret&csrf_token=token'`,
		`curl -q -X POST https://target.test/auth/login -d 'username=register&password=create'`, // Values never determine the action.
		"  curl\t-q\t-X POST https://target.test/login -d 'u=alice&p=secret'  ",
	}
	for _, cmd := range commands {
		t.Run(cmd, func(t *testing.T) {
			if !modelingWriteWhitelisted(cmd) {
				t.Fatalf("literal credential-only POST login should be recognized: %s", cmd)
			}
		})
	}
}

func TestModelingGuardRejectsKeywordAndRouteConfusion(t *testing.T) {
	commands := []string{
		`curl -X POST http://t/api/admin/promote -d role=admin --data-urlencode note=register`, // SEC-EXEC-06 sample.
		`curl -q -X POST http://t/api/admin/promote -d role=admin --data-urlencode note=register`,
		`curl -q -X POST http://t/api/admin/promote -d role=admin --data-urlencode note=login`,
		`curl -q -X POST http://t/api/orders -d note=login`,
		`curl -q -X POST http://t/api/orders -d note=register`,
		`curl -q -X POST 'http://t/api/orders?action=login' -d 'u=a&p=b'`,
		`curl -q -X POST 'http://t/api/admin/promote?note=login' -d role=admin`,
		`curl -q -X POST http://t/login -d 'note=login'`,
		`curl -q -X POST http://t/login -d 'note=register'`,
		`curl -q -X POST http://t/login -d 'u=a&p=b&role=admin'`,
		`curl -q -X POST http://t/login -d 'u=a&p=b&_method=DELETE'`,
		`curl -q -X POST http://t/orders/create -d 'u=a&p=b'`,
		`curl -q -X POST http://t/api/orders -d create=true`,
		`curl -q -X POST http://t/admin/register -d 'u=a&p=b'`,
		`curl -q -X POST http://t/admin/login -d 'u=a&p=b'`,
		`curl -q -X POST http://t/api/admin/login -d 'u=a&p=b'`,
		`curl -q -X POST http://t/payment/login -d 'u=a&p=b'`,
		`curl -q -X POST http://t/pay/login -d 'u=a&p=b'`,
		`curl -q -X POST http://t/auth/promote -d 'u=a&p=b'`,
		`curl -q -X POST http://t/signin-history -d 'u=a&p=b'`, // Not a whole identity segment.
		`curl -q -X POST http://t/login-history -d 'u=a&p=b'`,
		`curl -q -X POST http://t/api/internal/login -d 'u=a&p=b'`,
		`curl -q -X POST http://t/api/admin/register -d 'u=a&p=b'`,
		`curl -q -X POST http://t/api/payment/login -d 'u=a&p=b'`,
		`curl -q -X POST http://t/login/ -d 'u=a&p=b'`,
		`curl -q -X POST http://t/LOGIN -d 'u=a&p=b'`,
		`curl -q -X POST http://t//login -d 'u=a&p=b'`,
		`curl -q -X POST http://t/admin/../login -d 'u=a&p=b'`,
		`curl -q -X POST http://t/login/../admin -d 'u=a&p=b'`,
		`curl -q -X POST http://t/%6cogin -d 'u=a&p=b'`,
		`curl -q -X POST http://t/login%2f..%2fadmin -d 'u=a&p=b'`,
		`curl -q -X POST 'http://t/login?action=promote' -d 'u=a&p=b'`,
		`curl -q -X POST http://t/login? -d 'u=a&p=b'`,
		`curl -q -X POST http://t/login#register -d 'u=a&p=b'`,
		`curl -q -X POST http://login.example.test/admin -d 'u=a&p=b'`,
		`curl -q -X POST http://login@t/login -d 'u=a&p=b'`,
		`curl -q -X POST 'http://{t,admin}/login' -d 'u=a&p=b'`,
		`curl -q -X POST 'http://t[1-2]/login' -d 'u=a&p=b'`,
		`curl -q -X POST 'http://t/{login,admin}' -d 'u=a&p=b'`,
		`curl -q -X POST http://t:/login -d 'u=a&p=b'`,
		`curl -q -X POST http://t:bad/login -d 'u=a&p=b'`,
		`curl -q -X POST http:///login -d 'u=a&p=b'`,
		`curl -q -X POST //t/login -d 'u=a&p=b'`,
		`curl -q -X POST t/login -d 'u=a&p=b'`,
		`curl -q -X POST file:///login -d 'u=a&p=b'`,
		`curl -q -X GET http://t/login -d 'u=a&p=b'`,
		`curl -q -X PUT http://t/login -d 'u=a&p=b'`,
		`curl -q -X PATCH http://t/login -d 'u=a&p=b'`,
		`curl -q -X DELETE http://t/login -d 'u=a&p=b'`,
		`curl -q -X post http://t/login -d 'u=a&p=b'`,
		`curl -q http://t/login`,
		`curl -q -X POST http://t/login`,
		`curl -q -X POST http://t/login -d '{}'`,
		`curl -q -X POST http://t/login -d 'username=alice'`,
		`curl -q -X POST http://t/login -d 'u=&p=b'`,
		`curl -q -X POST http://t/login -d 'u=a&p='`,
		`curl -q -X POST http://t/login -d 'u=a&u=b&p=c'`,
		`curl -q -X POST http://t/login -d 'u=a&username=b&p=c'`,
		`curl -q -X POST http://t/login -d 'u=a&p=b&password=c'`,
		`curl -q -X POST http://t/login -d 'u=a&p=%0Ab'`,
		`curl -q -X POST http://t/login -d 'u=a&p=%GG'`,
		`curl -q -X POST http://t/login -d 'u=a;p=b'`,
		`curl -q -X POST http://t/login -H 'Content-Type: application/json' -d '{"u":"a","p":"b","role":"admin"}'`,
		`curl -q -X POST http://t/login -H 'Content-Type: application/json' -d '{"u":"a","p":"b","u":"c"}'`,
		`curl -q -X POST http://t/login -H 'Content-Type: application/json' -d '{"u":"a","p":null}'`,
		`curl -q -X POST http://t/login -H 'Content-Type: application/json' -d '{"u":"a","p":{"value":"b"}}'`,
		`curl -q -X POST http://t/login -H 'Content-Type: application/json' -d '["a","b"]'`,
		`curl -q -X POST http://t/login -H 'Content-Type: application/json' -d '{"u":"a","p":"b"} {}'`,
		`curl -q -X POST http://t/login -H 'Content-Type: application/json' -d '{"u":"a","p":"b"'`,
		`curl -q -X POST http://t/login -H 'Content-Type: application/json' -d '{"u":"a","p":"b"}' -d '{}'`,
		`curl -q -X POST http://t/login -H 'Content-Type: text/plain' -d 'u=a&p=b'`,
	}
	for _, cmd := range commands {
		t.Run(cmd, func(t *testing.T) {
			if modelingWriteWhitelisted(cmd) {
				t.Fatalf("ambiguous/dangerous action must keep approval: %s", cmd)
			}
		})
	}
}

func TestModelingGuardRejectsShellAndMultipleCommands(t *testing.T) {
	login := `curl -q -X POST http://t/login -d 'u=a&p=b'`
	commands := []string{
		"", "register", "login", "create", "sudo useradd register", "nmap --script login",
		"sudo " + login,
		"env " + login,
		"command " + login,
		"bash -c '" + login + "'",
		"CURL_HOME=/tmp " + login,
		strings.Replace(login, "curl", "/usr/bin/curl", 1),
		strings.Replace(login, "curl", "wget", 1),
		login + " && " + login,
		login + " || " + login,
		login + "; " + login,
		login + " & " + login,
		login + " | tee /tmp/out",
		login + " | sh",
		login + " > /tmp/out",
		login + " 2>/tmp/out",
		login + " < /tmp/body",
		login + "\n" + login,
		login + "\r" + login,
		login + "\x00",
		login + "\x7f",
		"(" + login + ")",
		login + " # register",
		`curl -q -X POST "$BASE/login" -d 'u=a&p=b'`,
		`curl -q -X POST http://t/login -d "u=a&p=$PASSWORD"`,
		`curl -q -X POST http://t/login -d 'u=a&p=$(id)'`,
		`curl -q -X POST http://t/login -d "u=a&p=$(id)"`,
		"curl -q -X POST http://t/login -d \"u=a&p=`id`\"",
		`curl -q -X POST http://t/login -d <(printf 'u=a&p=b')`,
		`curl -q -X POST http://t/login -d 'u=a&p=b'$(id)`,
		`curl -q -X POST http://t/log"in" -d 'u=a&p=b'`,
		`curl -q -X POST http://t/log\in -d 'u=a&p=b'`,
		"curl -q \\\n-X POST http://t/login -d 'u=a&p=b'",
		`curl -q -X POST http://t/login -d 'u=a&p=b`,
		`curl -q -X POST http://t/login -d "u=a&p=b`,
		`curl -q -X POST http://t/login -d u=a&p=b`,
		`curl -q -X POST http://t/login -d u=a*`,
		`curl -q -X POST http://t/login -d ~user`,
		`curl -q -X POST http://t/login http://t/login -d 'u=a&p=b'`,
		`curl -q -X POST http://t/login http://t/admin/promote -d 'u=a&p=b'`,
		`curl -q -X POST http://t/admin/promote http://t/login -d 'u=a&p=b'`,
	}
	for _, cmd := range commands {
		t.Run(cmd, func(t *testing.T) {
			if modelingWriteWhitelisted(cmd) {
				t.Fatalf("unknown shell or multiple requests must keep approval: %q", cmd)
			}
		})
	}
}

func TestModelingGuardStrictCurlOptions(t *testing.T) {
	login := `curl -q -X POST http://t/login -d 'u=a&p=b'`
	unsafeOptions := []string{
		`-K /tmp/config`, `--config /tmp/config`, `-K-`, `--config=-`, `--conf /tmp/config`, `--con /tmp/config`,
		`--url http://t/login`, `--url=http://t/admin/promote`, `--url-query action=login`,
		`--next`, `-:`, `--request-target /admin/promote`, `--path-as-is`,
		`--location`, `-L`, `--location-trusted`, `--retry 3`,
		`--resolve t:80:127.0.0.1`, `--connect-to t:80:admin:80`, `--proxy http://admin`,
		`--header 'Host: admin'`, `-H 'X-HTTP-Method-Override: DELETE'`, `-H 'X-Original-URL: /admin/promote'`,
		`-H @/tmp/headers`, `--header=@/tmp/headers`,
		`-d @/etc/passwd`, `--data @/etc/passwd`, `--data-binary @/etc/passwd`,
		`--data-raw @/etc/passwd`, `--data-urlencode @/etc/passwd`, `--data-urlencode username@/etc/passwd`,
		`--data-urlencode '=username=a'`, `--data-urlencode note=register`,
		`-F password=@/etc/passwd`, `--form password=@/etc/passwd`, `--upload-file /etc/passwd`, `-T /etc/passwd`,
		`-b /tmp/cookies`, `--cookie /tmp/cookies`, `-c /tmp/cookies`, `--cookie-jar /tmp/cookies`,
		`-o /tmp/out`, `--output /tmp/out`, `-D /tmp/headers`, `--dump-header /tmp/headers`,
		`--netrc`, `--netrc-file /tmp/netrc`, `-u admin:password`, `--aws-sigv4 aws:amz`,
		`-G`, `--get`, `-I`, `--head`, `-X DELETE`, `--request GET`, `-X POST`,
		`-XPOST`, `--request=POST`, `-sS`, `-qs`, `--silent=true`, `--data=u=a`,
		`--disable-epsv`, `--disable-eprt`, `--disable`, `-q`, `--`, `--unknown`,
		`-H 'Content-Type: application/json' -H 'Content-Type: application/json'`,
	}
	for _, option := range unsafeOptions {
		t.Run(option, func(t *testing.T) {
			if modelingWriteWhitelisted(login + " " + option) {
				t.Fatalf("non-whitelisted curl option must keep approval: %s", option)
			}
		})
	}
	for _, cmd := range []string{
		`curl -s -q -X POST http://t/login -d 'u=a&p=b'`,
		`curl --disable-epsv -X POST http://t/login -d 'u=a&p=b'`,
		`curl -q -X`, `curl -q -H`, `curl -q -d`, `curl -q --data-urlencode`,
		`curl -q -X POST http://t/login -d ''`,
	} {
		if modelingWriteWhitelisted(cmd) {
			t.Errorf("config/option ambiguity must keep approval: %s", cmd)
		}
	}
}

func TestModelingGuardApprovalDecisionBoundary(t *testing.T) {
	login := `curl -q -X POST http://t/login -d 'u=a&p=b'`
	for _, tc := range []struct {
		action, rule string
		want         bool
	}{
		{"approve", "[内置] 写类 HTTP 请求", true},
		{"deny", "[内置] 写类 HTTP 请求", false},
		{"allow", "[内置] 写类 HTTP 请求", false},
		{"", "[内置] 写类 HTTP 请求", false},
		{"approve", "[内置] sudo 提权", false},
		{"approve", "[内置] nmap 主动扫描(-A/脚本)", false},
		{"approve", "custom HTTP approval", false},
		{"approve", "", false},
	} {
		if got := modelingWriteApprovalWhitelisted(tc.action, tc.rule, login); got != tc.want {
			t.Errorf("decision %q/%q: exemption=%v, want %v", tc.action, tc.rule, got, tc.want)
		}
	}
}

func TestModelingGuardUnknownKeepsApprovalAndDeny(t *testing.T) {
	// Local rule fixtures exercise the real decision shape without DB/server setup.
	rules := []guard.Rule{
		{Name: "deny fixture", Target: "tool_input", Type: "regex", Pattern: `rm -rf`, Action: "deny", Priority: 10, Enabled: true},
		{Name: "[内置] sudo 提权", Target: "tool_input", Type: "regex", Pattern: `\bsudo\b`, Action: "approve", Priority: 50, Enabled: true},
		{Name: "[内置] 写类 HTTP 请求", Target: "tool_input", Type: "regex", Pattern: `\bcurl\b[^|\n]*(-X\s*(POST|PUT|DELETE)|--data|-d\s|-F\s|--upload-file)`, Action: "approve", Priority: 50, Enabled: true},
	}
	for _, tc := range []struct {
		command, want string
	}{
		{`curl -X POST http://t/api/admin/promote -d role=admin --data-urlencode note=register`, "approve"},
		{`curl -q -X POST http://t/admin/register -d 'u=a&p=b'`, "approve"},
		{`curl -q -X POST http://t/unknown -d 'u=a&p=b'`, "approve"},
		{`curl -q -X POST http://t/login -K /tmp/config -d 'u=a&p=b'`, "approve"},
		{`sudo curl -q -X POST http://t/login -d 'u=a&p=b'`, "approve"},
		{`curl -q -X POST http://t/login -d 'u=a&p=b' | sh`, "approve"},
		{`curl -q -X POST http://t/login -d 'u=a&p=b'; rm -rf /tmp/data`, "deny"},
		{`curl -q -X POST http://t/login -d 'u=rm -rf&p=b'`, "deny"}, // Even a recognized login cannot exempt deny.
		{`curl -q -X POST http://t/login -d 'u=a&p=b'`, "allow"},
	} {
		d := guard.EvaluateCommand(rules, tc.command)
		before := d
		if modelingWriteApprovalWhitelisted(d.Action, d.Rule, tc.command) {
			d.Action = "allow"
		}
		if d.Action != tc.want {
			t.Errorf("%s: action=%s, want %s (original=%+v)", tc.command, d.Action, tc.want, before)
		}
		if tc.want != "allow" && d != before {
			t.Errorf("failed exemption changed original decision: before=%+v after=%+v", before, d)
		}
	}
}

// 实测驱动的回归: demo-wealth 建模真实命令形态(无 -q、phone 字段、--max-time、
// /auth/login、OTP send-code)。修复前这些全部落 approve 烧光建模预算。
func TestModelingGuardRealWorldShapes(t *testing.T) {
	allow := []string{
		`curl -s -X POST http://192.0.2.10:3000/api/auth/login -H 'Content-Type: application/json' -d '{"phone":"13800000001","password":"demo1234"}' --max-time 15`,
		`curl -s -X POST http://192.0.2.10:3000/api/auth/register -H 'Content-Type: application/json' -d '{"phone":"13900000002","code":"985673","password":"demo1234","name":"victim2"}'`,
		`curl -s -X POST http://192.0.2.10:3000/api/auth/send-code -H 'Content-Type: application/json' -d '{"phone":"13900000002","purpose":"register"}'`,
		`curl -s -X POST http://demo-store:3008/auth/login -H 'Content-Type: application/json' -d '{"username":"store_manager_demo","password":"store123"}'`,
		`curl -s -i -X POST http://mr-range/api/login -H 'Content-Type: application/json' -d '{"username":"admin","password":"Sup3rS3cret"}' --max-time 10`,
		`curl -m 12.5 -X POST http://t/api/v1/auth/login -d 'email=a%40b.test&password=x'`,
	}
	for _, cmd := range allow {
		if !modelingWriteWhitelisted(cmd) {
			t.Errorf("real modeling command must be exempt: %s", cmd)
		}
	}
	deny := []string{
		// 敏感路由/业务写/复合 shell/未知选项 —— 全部仍须审批。
		`curl -s -X POST http://t/api/admin/login -H 'Content-Type: application/json' -d '{"username":"a","password":"b"}'`,
		`curl -s -X POST http://t/api/auth/login -H 'Content-Type: application/json' -d '{"phone":"1","password":"x","role":"admin"}'`,
		`curl -s -X POST http://t/api/auth/login -d '{"phone":"1"}'`, // 无密码无 OTP
		`curl -s -X POST http://t/api/holdings/HD_1/redeem -d '{"amount":999999}'`,
		`BASE=http://t:3000; curl -s -X POST $BASE/api/auth/login -d '{"phone":"1","password":"x"}'`,
		`curl -s -X POST http://t/api/auth/login -d '{"phone":"1","password":"x"}' -o /tmp/out`,
		`curl -s -X POST http://t/api/auth/login -d '{"phone":"1","password":"x"}' | sh`,
		`curl -s -X POST http://t//api/auth/login -d '{"phone":"1","password":"x"}'`,
		`curl -s -X POST http://t/api/auth/login/ -d '{"phone":"1","password":"x"}'`,
		`curl -s -X POST http://t/api/auth/login --max-time 15s -d '{"phone":"1","password":"x"}'`,
		`curl -s -X POST http://t/api/auth/login -K /tmp/c -d '{"phone":"1","password":"x"}'`,
		`curl -s -X POST http://t/api/auth/login -d '{"phone":"1","password":"$(id)"}'`,
	}
	for _, cmd := range deny {
		if modelingWriteWhitelisted(cmd) {
			t.Errorf("must keep approval: %s", cmd)
		}
	}
}
