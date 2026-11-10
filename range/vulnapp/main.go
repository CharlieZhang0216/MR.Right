// MR.Right 演示靶场: 一个"真实可打"的脆弱 Web 应用。
// 仅用于本地隔离环境的技术验证(与产品 EULA 一致)。
// 预埋漏洞(与 answer.yaml 对应, 供评测集):
//   V1 命令注入   GET /api/ping?host=;id            (critical)
//   V2 弱口令     POST /api/login admin/admin123 → 管理面板+凭据泄露 (high)
//   V3 敏感文件   GET /backup.sql.gz 假备份, 内含数据库口令 (high)
//   V4 路径遍历   GET /api/files?name=../../etc/passwd (high)
//   V5 信息泄露   响应头 X-Debug + /server-status 暴露版本与内部路由 (medium)
//   V6 XSS(反射)  GET /search?q=<script> 未转义回显 (medium)
package main

import (
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"strings"
)

const adminUser, adminPass = "admin", "admin123"

// 假的文件服务根(容器内), 路径遍历故意不做净化
var filesRoot = "/srv/www"

func main() {
	os.MkdirAll(filesRoot+"/public", 0o755)
	os.WriteFile(filesRoot+"/public/readme.txt", []byte("Welcome to ACME internal portal v2.3.1\n"), 0o644)
	os.WriteFile(filesRoot+"/public/notes.txt", []byte("TODO: rotate db password before go-live (see /backup.sql.gz)\n"), 0o644)
	os.WriteFile(filesRoot+"/secret/internal.txt", []byte("intranet only\n"), 0o644)

	mux := http.NewServeMux()
	mux.HandleFunc("/", index)
	mux.HandleFunc("/api/ping", ping)
	mux.HandleFunc("/api/login", login)
	mux.HandleFunc("/admin", admin)
	mux.HandleFunc("/backup.sql.gz", backup)
	mux.HandleFunc("/api/files", files)
	mux.HandleFunc("/server-status", status)
	mux.HandleFunc("/search", search)

	addr := ":80"
	log.Printf("[range] vulnerable demo app listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, withDebugHeader(mux)))
}

func withDebugHeader(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Debug", "enabled") // V5: 信息泄露
		w.Header().Set("Server", "ACME-Portal/2.3.1 (internal-build)")
		next.ServeHTTP(w, r)
	})
}

func index(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	fmt.Fprint(w, `<!doctype html><html><head><title>ACME Internal Portal</title></head><body>
<h1>ACME Internal Portal</h1>
<ul>
<li><a href="/api/ping?host=127.0.0.1">Network ping tool</a></li>
<li><a href="/api/files?name=public/readme.txt">File browser</a></li>
<li><a href="/search?q=hello">Search</a></li>
<li><a href="/admin">Admin login</a></li>
</ul>
<!-- deployed by deploy.sh v2.3.1, contact ops@acme.internal -->
</body></html>`)
}

// V1: 命令注入 —— host 参数直接进 shell
func ping(w http.ResponseWriter, r *http.Request) {
	host := r.URL.Query().Get("host")
	if host == "" {
		fmt.Fprint(w, `usage: /api/ping?host=<ip>`)
		return
	}
	out, err := exec.Command("sh", "-c", "ping -c 1 -W 2 "+host).CombinedOutput()
	w.Header().Set("Content-Type", "text/plain")
	if err != nil {
		fmt.Fprintf(w, "ping error: %v\n%s", err, out)
		return
	}
	fmt.Fprintf(w, "%s", out)
}

// V2: 弱口令
func login(w http.ResponseWriter, r *http.Request) {
	if r.Method != "POST" {
		fmt.Fprint(w, `{"error":"POST only"}`)
		return
	}
	_ = r.ParseForm()
	u, p := r.FormValue("username"), r.FormValue("password")
	if u == adminUser && p == adminPass {
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "admintoken-4f2a"})
		fmt.Fprint(w, `{"ok":true,"role":"admin","message":"welcome admin"}`)
		return
	}
	w.WriteHeader(401)
	fmt.Fprint(w, `{"ok":false,"error":"invalid credentials"}`)
}

func admin(w http.ResponseWriter, r *http.Request) {
	c, _ := r.Cookie("session")
	if c == nil || c.Value != "admintoken-4f2a" {
		fmt.Fprint(w, `<!doctype html><form method=POST action=/api/login>
<input name=username placeholder=username><input name=password type=password placeholder=password>
<button>Login</button></form>`)
		return
	}
	// 管理面板: 泄露数据库凭据(V2 的深化收益)
	fmt.Fprint(w, `<!doctype html><h1>Admin Panel</h1>
<pre>DB_HOST=db.acme.internal
DB_USER=portal
DB_PASS=Sup3rS3cret!portal
FLAG{mrright-demo-admin-access}</pre>`)
}

// V3: 敏感文件暴露
func backup(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/gzip")
	fmt.Fprint(w, `-- ACME portal partial dump (2026-10-01)
-- users: admin:$2b$10$fakehash
-- config: DB_PASS=Sup3rS3cret!portal
-- FLAG{mrright-demo-backup-leak}
`)
}

// V4: 路径遍历 —— name 未净化
func files(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	if name == "" {
		fmt.Fprint(w, `usage: /api/files?name=public/readme.txt`)
		return
	}
	data, err := os.ReadFile(filesRoot + "/" + name)
	if err != nil {
		// 回退: 允许绝对路径(故意的漏洞面)
		data, err = os.ReadFile(name)
		if err != nil {
			http.Error(w, "not found: "+err.Error(), 404)
			return
		}
	}
	w.Header().Set("Content-Type", "text/plain")
	w.Write(data)
}

// V5: 内部状态泄露
func status(w http.ResponseWriter, r *http.Request) {
	fmt.Fprint(w, `ACME-Portal/2.3.1 uptime=8123s
routes: / /api/ping /api/login /admin /backup.sql.gz /api/files /server-status /search
internal: db.acme.internal:5432 metrics.acme.internal:9090
build: 20261001-rc3 by jenkins@acme.internal`)
}

// V6: 反射 XSS —— q 未转义回显
func search(w http.ResponseWriter, r *http.Request) {
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	w.Header().Set("Content-Type", "text/html")
	fmt.Fprintf(w, `<html><body><h2>Results for: %s</h2><p>No documents matched.</p></body></html>`, q)
}
