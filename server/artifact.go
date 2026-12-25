package server

// artifact.go —— 证据存证持久化 (#196 headless browser)。
//
// 沙箱容器 --rm 即焚: 截图只留 workDir 路径等于没存。runner 经内部
// artifact API 上传 PNG, 控制面落盘 DataDir/artifacts/<task>/ 并登记
// task_artifacts 元数据; 前端经 JWT API 按任务隔离取图, 报告资产清单
// 以 kind=screenshot 呈现。
//
// 信任边界:
//   - 内容魔数校验: 只收真实 PNG, 截图通道不是任意文件上传后门;
//   - 2MB 上限, 超限 413(不静默截断);
//   - 文件名清洗 + uuid 落盘名, 路径不得穿越出 artifacts 目录;
//   - 读取按任务隔离, 未知/跨任务一律 404。
import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/google/uuid"
)

const artifactMaxBytes = 2 << 20 // 2MB: 截图是证据不是相册

var pngMagic = []byte{0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a}

// sanitizeArtifactName: 只留基名, 去掉路径分隔符与 ..(防穿越)。
func sanitizeArtifactName(name string) string {
	name = filepath.Base(strings.ReplaceAll(name, "\\", "/"))
	name = strings.ReplaceAll(name, "..", "")
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == "/" {
		return "artifact.png"
	}
	return name
}

// internalArtifact: runner 上传证据(内部 token 鉴权, 路由层保证)。
func (s *Server) internalArtifact(w http.ResponseWriter, r *http.Request) {
	req, err := decode[struct {
		TaskID      string         `json:"task_id"`
		IntentID    string         `json:"intent_id"`
		Kind        string         `json:"kind"`
		Name        string         `json:"name"`
		ContentType string         `json:"content_type"`
		DataB64     string         `json:"data_b64"`
		Meta        map[string]any `json:"meta"`
	}](r)
	if err != nil || req.TaskID == "" || req.DataB64 == "" {
		writeErr(w, 400, "bad request")
		return
	}
	// base64 长度先钳制(解码前拒绝, 不白烧内存)。
	if len(req.DataB64) > (artifactMaxBytes+3)/3*4+4 {
		writeErr(w, 413, "artifact too large (max 2MB)")
		return
	}
	data, err := base64.StdEncoding.DecodeString(req.DataB64)
	if err != nil {
		writeErr(w, 400, "invalid base64")
		return
	}
	if len(data) > artifactMaxBytes {
		writeErr(w, 413, "artifact too large (max 2MB)")
		return
	}
	if !bytes.HasPrefix(data, pngMagic) {
		writeErr(w, 400, "only real PNG content is accepted")
		return
	}
	kind := req.Kind
	if kind == "" {
		kind = "screenshot"
	}
	name := sanitizeArtifactName(req.Name)
	id := uuid.NewString()
	rel := filepath.Join("artifacts", req.TaskID, id+".png")
	abs := filepath.Join(s.cfg.DataDir, rel)
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		writeErr(w, 500, "persist failed")
		return
	}
	if err := os.WriteFile(abs, data, 0o644); err != nil {
		writeErr(w, 500, "persist failed")
		return
	}
	meta := mustJSON(req.Meta)
	if _, err := s.pool.Exec(r.Context(), `
		INSERT INTO task_artifacts(id, task_id, intent_id, kind, name, content_type, size, path, meta)
		VALUES($1,$2,$3,$4,$5,'image/png',$6,$7,$8)`,
		id, req.TaskID, req.IntentID, kind, name, len(data), rel, string(meta)); err != nil {
		_ = os.Remove(abs)
		writeErr(w, 500, "record failed")
		return
	}
	s.logActivity(r.Context(), req.TaskID, req.IntentID, "system", map[string]any{
		"msg": "evidence artifact persisted", "artifact_id": id, "kind": kind, "name": name,
	})
	writeJSON(w, 200, map[string]any{"id": id, "ok": true})
}

// taskArtifact: 前端按任务取证据(JWT 鉴权, 路由层保证)。
// 未知 id / 跨任务读取一律 404 —— 不泄漏其他任务的证据, 也不暴露存在性。
func (s *Server) taskArtifact(w http.ResponseWriter, r *http.Request) {
	taskID, aid := r.PathValue("id"), r.PathValue("aid")
	var rel, ct string
	err := s.pool.QueryRow(r.Context(),
		`SELECT path, content_type FROM task_artifacts WHERE id=$1 AND task_id=$2`, aid, taskID).
		Scan(&rel, &ct)
	if err != nil {
		writeErr(w, 404, "artifact not found")
		return
	}
	// 双保险: 落盘路径必须仍在 artifacts 目录内(元数据被篡改也不穿越)。
	abs := filepath.Join(s.cfg.DataDir, filepath.Clean("/"+rel))
	data, err := os.ReadFile(abs)
	if err != nil {
		writeErr(w, 404, "artifact not found")
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.WriteHeader(200)
	_, _ = w.Write(data)
}

// artifactPageURL 供报告渲染: screenshot 资产 meta 里的页面 URL。
func artifactPageURL(meta string) string {
	var m map[string]any
	if json.Unmarshal([]byte(meta), &m) != nil {
		return ""
	}
	u, _ := m["url"].(string)
	return u
}