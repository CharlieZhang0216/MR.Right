package main

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	authContextTestReportToken        = "auth-context-report-token-0123456789abcdef"
	authContextTestRunnerToken        = "auth-context-runner-secret"
	authContextTestAuthorization      = "Bearer target-authorization-secret"
	authContextTestCookie             = "session=target-cookie-secret"
	authContextTestProxyAuthorization = "Basic proxy-credential-secret"
	authContextTestTimeout            = 2 * time.Second
)

// Independent oracle for the length-delimited, field-separated HMAC wire format.
func authContextTestDigest(key string, authorization, cookies []string) string {
	var input bytes.Buffer
	for _, values := range [][]string{authorization, cookies} {
		for _, value := range values {
			input.WriteString(strconv.Itoa(len(value)))
			input.WriteByte(':')
			input.WriteString(value)
			input.WriteByte(';')
		}
		input.WriteByte(0)
	}
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(input.Bytes())
	return "hmac-sha256:" + hex.EncodeToString(mac.Sum(nil))
}

func TestAuthContextHelper(t *testing.T) {
	p := &Proxy{cfg: config{reportTok: authContextTestReportToken}}
	for _, tc := range []struct {
		name   string
		header http.Header
	}{
		{"no_headers", nil},
		{"proxy_only", http.Header{"Proxy-Authorization": {authContextTestProxyAuthorization}}},
		{"authorization", http.Header{"Authorization": {authContextTestAuthorization}}},
		{"cookie", http.Header{"Cookie": {authContextTestCookie}}},
		{"both", http.Header{"Authorization": {authContextTestAuthorization}, "Cookie": {authContextTestCookie}}},
		{"multiple_values", http.Header{"Authorization": {authContextTestAuthorization, "Bearer second-secret"}, "Cookie": {authContextTestCookie, "csrf=second-cookie-secret"}}},
		{"explicit_empty_authorization", http.Header{"Authorization": {""}}},
		{"explicit_empty_cookie", http.Header{"Cookie": {""}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &http.Request{Header: tc.header.Clone()}
			before := r.Header.Clone()
			authorization, cookies := r.Header.Values("Authorization"), r.Header.Values("Cookie")
			want := "anonymous"
			if len(authorization) > 0 || len(cookies) > 0 {
				want = authContextTestDigest(authContextTestReportToken, authorization, cookies)
			}
			for i := 0; i < 3; i++ {
				if got := p.authContext(r); got != want {
					t.Fatalf("authContext = %q, want %q", got, want)
				}
			}
			if !reflect.DeepEqual(r.Header, before) {
				t.Fatal("authContext mutated request headers")
			}
			authContextTestNoSecrets(t, []byte(want))
		})
	}
}

func TestAuthContextUnknown(t *testing.T) {
	for _, key := range []string{"", "short", strings.Repeat("x", 31), authContextTestReportToken} {
		p := &Proxy{cfg: config{reportTok: key}}
		if got := p.authContext(nil); got != "" {
			t.Errorf("nil request must be unknown, got %q", got)
		}
		if len(key) < 32 {
			for _, r := range []*http.Request{
				{Header: nil},
				{Header: http.Header{"Authorization": {authContextTestAuthorization}, "Cookie": {authContextTestCookie}}},
			} {
				if got := p.authContext(r); got != "" {
					t.Errorf("key length %d must be unknown, got %q", len(key), got)
				}
			}
		}
	}
	p := &Proxy{cfg: config{reportTok: strings.Repeat("x", 32)}}
	r := &http.Request{Header: http.Header{"Authorization": {authContextTestAuthorization}}}
	if got, want := p.authContext(r), authContextTestDigest(p.cfg.reportTok, r.Header.Values("Authorization"), nil); got != want {
		t.Fatalf("32-byte key: got %q, want %q", got, want)
	}
}

func TestAuthContextCredentialIsolation(t *testing.T) {
	p := &Proxy{cfg: config{reportTok: authContextTestReportToken, internalTok: authContextTestRunnerToken}}
	r := &http.Request{Header: http.Header{
		"Authorization": {authContextTestAuthorization}, "Cookie": {authContextTestCookie},
		"Proxy-Authorization": {authContextTestProxyAuthorization},
	}}
	baseline := p.authContext(r)
	for _, field := range []string{"Authorization", "Cookie"} {
		changed := &http.Request{Header: r.Header.Clone()}
		changed.Header.Set(field, "changed-target-secret")
		if p.authContext(changed) == baseline {
			t.Errorf("changing %s did not change digest", field)
		}
		changed.Header = r.Header.Clone()
		changed.Header.Add(field, "additional-target-secret")
		if p.authContext(changed) == baseline {
			t.Errorf("adding a %s value did not change digest", field)
		}
	}
	other := &Proxy{cfg: p.cfg}
	other.cfg.reportTok = "other-auth-context-report-token-0123456789abcdef"
	if other.authContext(r) == baseline {
		t.Error("changing report token did not change digest")
	}
	other.cfg = p.cfg
	other.cfg.internalTok = "different-runner-secret"
	if other.authContext(r) != baseline {
		t.Error("runner credential affected target digest")
	}
	for _, proxyAuthorization := range []string{"", "Basic different-proxy-secret"} {
		changed := &http.Request{Header: r.Header.Clone()}
		changed.Header.Del("Proxy-Authorization")
		if proxyAuthorization != "" {
			changed.Header.Set("Proxy-Authorization", proxyAuthorization)
		}
		if p.authContext(changed) != baseline {
			t.Error("proxy credential affected target digest")
		}
	}
	// Length prefixes and field separators must prevent ambiguous concatenations.
	for _, pair := range [][2]http.Header{
		{{"Authorization": {"a", "bc"}}, {"Authorization": {"ab", "c"}}},
		{{"Authorization": {"same-value"}}, {"Cookie": {"same-value"}}},
	} {
		if p.authContext(&http.Request{Header: pair[0]}) == p.authContext(&http.Request{Header: pair[1]}) {
			t.Error("distinct header framing produced the same digest")
		}
	}
	authContextTestNoSecrets(t, []byte(baseline))
}

type authContextTestCapture struct {
	raw          []byte
	header       http.Header
	method, path string
	err          error
}

// The only TCP listener is a loopback report receiver; target traffic uses pipes.
func authContextTestReporter(t *testing.T) (*Proxy, <-chan authContextTestCapture) {
	t.Helper()
	reports := make(chan authContextTestCapture, 4)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		capture := authContextTestCapture{raw: raw, header: r.Header.Clone(), method: r.Method, path: r.URL.Path, err: err}
		select {
		case reports <- capture:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	srv.Config.ReadTimeout = authContextTestTimeout
	srv.Config.WriteTimeout = authContextTestTimeout
	srv.Start()
	client := srv.Client()
	client.Timeout = authContextTestTimeout
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	t.Cleanup(func() { client.CloseIdleConnections(); srv.Close() })
	return &Proxy{cfg: config{
		server: srv.URL, reportTok: authContextTestReportToken, internalTok: authContextTestRunnerToken,
		maxBodyStore: 1024,
	}, reportClient: client}, reports
}

func authContextTestReceive(t *testing.T, reports <-chan authContextTestCapture) trafficReport {
	t.Helper()
	select {
	case capture := <-reports:
		if capture.err != nil {
			t.Fatal(capture.err)
		}
		if capture.method != http.MethodPost || capture.path != "/api/internal/traffic" {
			t.Fatalf("unexpected report endpoint: %s %s", capture.method, capture.path)
		}
		if capture.header.Get("X-Internal-Token") != authContextTestReportToken {
			t.Fatal("report did not use independent traffic credential")
		}
		if capture.header.Get("Content-Type") != "application/json" {
			t.Fatal("report is not JSON")
		}
		for _, field := range []string{"Authorization", "Cookie", "Proxy-Authorization"} {
			if len(capture.header.Values(field)) != 0 {
				t.Errorf("report leaked %s header", field)
			}
		}
		authContextTestNoSecrets(t, capture.raw)
		var rep trafficReport
		if err := json.Unmarshal(capture.raw, &rep); err != nil {
			t.Fatal(err)
		}
		return rep
	case <-time.After(authContextTestTimeout):
		t.Fatal("timed out waiting for local traffic report")
		return trafficReport{}
	}
}

func authContextTestNoSecrets(t *testing.T, raw []byte) {
	t.Helper()
	for _, secret := range []string{
		authContextTestAuthorization, "target-authorization-secret",
		authContextTestCookie, "target-cookie-secret", authContextTestProxyAuthorization,
		"proxy-credential-secret", authContextTestRunnerToken, authContextTestReportToken,
		"second-secret", "second-cookie-secret",
	} {
		if bytes.Contains(raw, []byte(secret)) {
			t.Error("authentication plaintext leaked in digest/report")
		}
	}
}

func TestAuthContextReportTraffic(t *testing.T) {
	for _, tc := range []struct {
		name                  string
		authorization, cookie string
	}{
		{"authorization", authContextTestAuthorization, ""},
		{"cookie", "", authContextTestCookie},
		{"both", authContextTestAuthorization, authContextTestCookie},
		{"anonymous_with_proxy_credentials", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, reports := authContextTestReporter(t)
			r := httptest.NewRequest(http.MethodGet, "http://target.invalid:8080/check?q=1", nil)
			r.Header.Set("Proxy-Authorization", authContextTestProxyAuthorization)
			if tc.authorization != "" {
				r.Header.Set("Authorization", tc.authorization)
			}
			if tc.cookie != "" {
				r.Header.Set("Cookie", tc.cookie)
			}
			want := "anonymous"
			if tc.authorization != "" || tc.cookie != "" {
				want = authContextTestDigest(authContextTestReportToken, r.Header.Values("Authorization"), r.Header.Values("Cookie"))
			}
			p.reportTraffic(r, proxyCred{taskID: "auth-context-task", ok: true}, r.URL.Host,
				http.StatusCreated, false, "", []byte("request-body"), []byte("response-body"), 7*time.Millisecond, 0)
			rep := authContextTestReceive(t, reports)
			if rep.AuthContext != want {
				t.Fatalf("report digest = %q, want %q", rep.AuthContext, want)
			}
			if rep.TaskID != "auth-context-task" || rep.Host != r.URL.Host || rep.Method != r.Method || rep.URL != r.URL.String() ||
				rep.StatusCode != http.StatusCreated || rep.DurationMs != 7 || rep.ReqBody != "request-body" || rep.RespBody != "response-body" || rep.Denied || rep.DenyReason != "" {
				t.Fatalf("incorrect ordinary report: %+v", rep)
			}
		})
	}
}

func TestAuthContextReportConnectOpaque(t *testing.T) {
	for _, denied := range []bool{false, true} {
		p, reports := authContextTestReporter(t)
		reason := ""
		if denied {
			reason = "test-deny"
		}
		p.reportConnect(proxyCred{taskID: "auth-context-task", ok: true}, "target.invalid:443", denied, reason, 0)
		rep := authContextTestReceive(t, reports)
		if rep.AuthContext != "" {
			t.Fatalf("opaque CONNECT context must be unknown, got %q", rep.AuthContext)
		}
		if rep.TaskID != "auth-context-task" || rep.Host != "target.invalid:443" || rep.Method != http.MethodConnect || rep.URL != "https://target.invalid:443" || rep.Denied != denied || rep.DenyReason != reason {
			t.Fatalf("incorrect opaque report: %+v", rep)
		}
	}
}

func TestAuthContextSniffTunnelPlainHTTP(t *testing.T) {
	for _, authenticated := range []bool{false, true} {
		name := "anonymous"
		if authenticated {
			name = "authenticated"
		}
		t.Run(name, func(t *testing.T) {
			p, reports := authContextTestReporter(t)
			client, tunnelClient := net.Pipe()
			tunnelTarget, target := net.Pipe()
			conns := []net.Conn{client, tunnelClient, tunnelTarget, target}
			for _, conn := range conns {
				if err := conn.SetDeadline(time.Now().Add(authContextTestTimeout)); err != nil {
					t.Fatal(err)
				}
			}
			sniffDone, targetDone := make(chan struct{}), make(chan struct{})
			t.Cleanup(func() {
				for _, conn := range conns {
					conn.Close()
				}
				for _, done := range []chan struct{}{sniffDone, targetDone} {
					select {
					case <-done:
					case <-time.After(authContextTestTimeout):
						t.Error("local tunnel goroutine did not stop")
					}
				}
			})
			upstream := make(chan error, 1)
			go func() {
				defer close(targetDone)
				defer target.Close()
				r, err := http.ReadRequest(bufio.NewReader(target))
				if err == nil {
					r.Body.Close()
					if r.Method != http.MethodGet || r.RequestURI != "/check?q=1" || r.Host != "target.invalid:8080" {
						err = io.ErrUnexpectedEOF
					} else {
						_, err = io.WriteString(target, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
					}
				}
				upstream <- err
			}()
			go func() {
				defer close(sniffDone)
				p.sniffTunnel(tunnelClient, tunnelTarget, proxyCred{taskID: "auth-context-task", ok: true}, "target.invalid:8080")
			}()
			request := "GET /check?q=1 HTTP/1.1\r\nHost: target.invalid:8080\r\n"
			want := "anonymous"
			if authenticated {
				request += "Authorization: " + authContextTestAuthorization + "\r\nCookie: " + authContextTestCookie + "\r\n"
				want = authContextTestDigest(authContextTestReportToken, []string{authContextTestAuthorization}, []string{authContextTestCookie})
			}
			if _, err := io.WriteString(client, request+"\r\n"); err != nil {
				t.Fatal(err)
			}
			resp, err := http.ReadResponse(bufio.NewReader(client), &http.Request{Method: http.MethodGet})
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK || string(body) != "hello" {
				t.Fatalf("local tunnel response: status=%d body=%q err=%v", resp.StatusCode, body, err)
			}
			select {
			case err := <-upstream:
				if err != nil {
					t.Fatalf("local GET forwarding failed: %v", err)
				}
			case <-time.After(authContextTestTimeout):
				t.Fatal("local target timed out")
			}
			rep := authContextTestReceive(t, reports)
			if rep.AuthContext != want {
				t.Fatalf("tunnel digest = %q, want %q", rep.AuthContext, want)
			}
			if rep.TaskID != "auth-context-task" || rep.Host != "target.invalid:8080" || rep.Method != http.MethodGet || rep.URL != "http://target.invalid:8080/check?q=1" || rep.StatusCode != http.StatusOK || rep.ReqBody != "" || rep.RespBody != "hello" || rep.Denied {
				t.Fatalf("incorrect plaintext tunnel report: %+v", rep)
			}
		})
	}
}
