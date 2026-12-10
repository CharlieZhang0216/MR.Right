package server

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// ★ 哈希链审计账本 + Ed25519 签名头(借鉴 Luffy substrate/ledger, ADR D6 同构)。
//
// 为什么需要: traffic/activity/findings 是普通 PG 表 —— 拿到 DB 写权限的人
// 可以改裁决、抽证据、重写历史, 平台全盲。审计链把「裁决类事件」变成
// 可核验的追加日志:
//   - 改单条 → hash 与链上记录不符;
//   - 重排/抽条 → prev_hash 断链;
//   - 末尾截断 → 签名头钉住的长度/链尾不符;
//   - 前向重写(整链重建) → 攻击者没有私钥, 签名头验不过。
//
// 覆盖范围(裁决类事件, 不是全量流量): finding 人工状态变更、证据绑定/解绑、
// skeptic 裁决(带证据内容摘要)、scope 授予/撤销、审批决定。
// 链只追加 —— 不提供任何修改/删除接口。
//
// 密钥: Ed25519 私钥存 DataDir/audit.key(0600, 与 jwt.key 同范式);
// 公钥随 head API 公开, 任何人可离线核验。跨部署锚定(外部公证)是后续工作。

const auditGenesisHash = "0000000000000000000000000000000000000000000000000000000000000000"

// auditRow: 链上一条记录(与 audit_chain 表行同构)。
type auditRow struct {
	Seq      int64  `json:"seq"`
	TaskID   string `json:"task_id"`
	Kind     string `json:"kind"`
	Payload  string `json:"payload"`
	PrevHash string `json:"prev_hash"`
	Hash     string `json:"hash"`
}

// auditCanonicalPayload: 载荷归一化 —— JSON 键排序 + 紧凑序列化,
// 保证同一语义载荷的 hash 稳定(键序抖动不得制造假断链)。
// 非法 JSON 原样保留(不静默丢弃证据), 确定性不变。
func auditCanonicalPayload(raw string) string {
	var v any
	if err := json.Unmarshal([]byte(raw), &v); err != nil {
		return raw
	}
	b, err := json.Marshal(v) // encoding/json 对 map 键自动排序
	if err != nil {
		return raw
	}
	return string(b)
}

// auditHash: sha256(prev_hash | seq | task_id | kind | canonical_payload)。
// 字段间用 \x00 分隔, 防拼接歧义。
func auditHash(prev string, seq int64, taskID, kind, payload string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%d\x00%s\x00%s\x00%s", prev, seq, taskID, kind, auditCanonicalPayload(payload))
	return hex.EncodeToString(h.Sum(nil))
}

// buildAuditChain: 从原始事件行构造链(测试/重建用; 生产走 appendAudit)。
func buildAuditChain(rows []auditRow) []auditRow {
	out := make([]auditRow, len(rows))
	prev := auditGenesisHash
	for i, r := range rows {
		r.Seq = int64(i + 1)
		r.PrevHash = prev
		r.Hash = auditHash(prev, r.Seq, r.TaskID, r.Kind, r.Payload)
		out[i] = r
		prev = r.Hash
	}
	return out
}

// verifyAuditChain: 逐行重算 hash 并核对链接。返回 (完整?, 首个断点 seq)。
// 断点定位: hash 不符或 prev_hash 断链的那一行(1-based); 完整时 0。
func verifyAuditChain(chain []auditRow) (bool, int64) {
	prev := auditGenesisHash
	for i, r := range chain {
		if r.Seq != int64(i+1) {
			return false, r.Seq
		}
		if r.PrevHash != prev {
			return false, r.Seq
		}
		if auditHash(r.PrevHash, r.Seq, r.TaskID, r.Kind, r.Payload) != r.Hash {
			return false, r.Seq
		}
		prev = r.Hash
	}
	return true, 0
}

// auditHead: 签名头 —— 钉住链尾 hash 与长度, Ed25519 签名。
type auditHead struct {
	Length    int    `json:"length"`
	TipHash   string `json:"tip_hash"`
	Signature string `json:"signature"` // hex(Ed25519 over length|tip_hash)
	PublicKey string `json:"public_key"`
}

func auditHeadMessage(length int, tipHash string) []byte {
	return []byte(fmt.Sprintf("mrright-audit-head\x00%d\x00%s", length, tipHash))
}

func signAuditHead(chain []auditRow, priv ed25519.PrivateKey) auditHead {
	tip := auditGenesisHash
	if len(chain) > 0 {
		tip = chain[len(chain)-1].Hash
	}
	sig := ed25519.Sign(priv, auditHeadMessage(len(chain), tip))
	return auditHead{
		Length:    len(chain),
		TipHash:   tip,
		Signature: hex.EncodeToString(sig),
		PublicKey: hex.EncodeToString(priv.Public().(ed25519.PublicKey)),
	}
}

func verifyAuditHead(head auditHead, chain []auditRow, pub ed25519.PublicKey) bool {
	tip := auditGenesisHash
	if len(chain) > 0 {
		tip = chain[len(chain)-1].Hash
	}
	if head.Length != len(chain) || head.TipHash != tip {
		return false
	}
	sig, err := hex.DecodeString(head.Signature)
	if err != nil {
		return false
	}
	return ed25519.Verify(pub, auditHeadMessage(head.Length, head.TipHash), sig)
}

// ---------- 落库追加(advisory lock 串行化, 并发不断链) ----------

// auditMu 进程内串行 + PG advisory lock 跨进程串行(双保险)。
var auditMu sync.Mutex

// appendAudit: 追加一条裁决类事件。失败只记日志不阻断业务 ——
// 审计链是证据完整性层, 不是业务可用性层; 但失败必须可见(log)。
func (s *Server) appendAudit(ctx context.Context, taskID, kind string, payload any) {
	auditMu.Lock()
	defer auditMu.Unlock()
	raw := string(mustJSON(payload))
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		log.Printf("[audit] begin: %v", err)
		return
	}
	defer func() { _ = tx.Rollback(ctx) }()
	// advisory lock: 同一时刻只有一个追加者(跨进程也成立)。
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(732001)`); err != nil {
		log.Printf("[audit] lock: %v", err)
		return
	}
	var prev string
	var maxSeq int64
	if err := tx.QueryRow(ctx, `SELECT coalesce(max(seq),0) FROM audit_chain`).Scan(&maxSeq); err != nil {
		log.Printf("[audit] max seq: %v", err)
		return
	}
	prev = auditGenesisHash
	if maxSeq > 0 {
		if err := tx.QueryRow(ctx, `SELECT hash FROM audit_chain WHERE seq=$1`, maxSeq).Scan(&prev); err != nil {
			log.Printf("[audit] tip: %v", err)
			return
		}
	}
	seq := maxSeq + 1
	hash := auditHash(prev, seq, taskID, kind, raw)
	if _, err := tx.Exec(ctx, `
		INSERT INTO audit_chain(seq, task_id, kind, payload, prev_hash, hash)
		VALUES($1,$2,$3,$4,$5,$6)`, seq, taskID, kind, raw, prev, hash); err != nil {
		log.Printf("[audit] insert: %v", err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		log.Printf("[audit] commit: %v", err)
		return
	}
	s.refreshAuditHead(ctx)
}

// ---------- 密钥与签名头持久化 ----------

func (s *Server) auditKey() (ed25519.PublicKey, ed25519.PrivateKey, error) {
	dir := s.cfg.DataDir
	if dir == "" {
		dir = "data"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, nil, err
	}
	p := filepath.Join(dir, "audit.key")
	if b, err := os.ReadFile(p); err == nil && len(b) == ed25519.PrivateKeySize {
		priv := ed25519.PrivateKey(b)
		return priv.Public().(ed25519.PublicKey), priv, nil
	}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(p, priv, 0o600); err != nil {
		return nil, nil, err
	}
	log.Printf("[audit] generated new ed25519 audit key at %s", p)
	return pub, priv, nil
}

// refreshAuditHead: 每次追加后重签头并落 settings(单一事实来源)。
// 头被篡改/删除时 verify 会显式报错, 不静默通过。
func (s *Server) refreshAuditHead(ctx context.Context) {
	chain, err := s.loadAuditChain(ctx)
	if err != nil {
		log.Printf("[audit] load for head: %v", err)
		return
	}
	_, priv, err := s.auditKey()
	if err != nil {
		log.Printf("[audit] key: %v", err)
		return
	}
	head := signAuditHead(chain, priv)
	_ = s.setSetting(ctx, "audit.head", string(mustJSON(head)))
}

func (s *Server) loadAuditChain(ctx context.Context) ([]auditRow, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT seq, task_id, kind, payload::text, prev_hash, hash FROM audit_chain ORDER BY seq`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []auditRow
	for rows.Next() {
		var r auditRow
		if err := rows.Scan(&r.Seq, &r.TaskID, &r.Kind, &r.Payload, &r.PrevHash, &r.Hash); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ---------- API ----------

// auditVerify: GET /api/audit/verify — 全链重算 + 签名头核验。
// 任何一环失败都显式报错并定位, 绝不静默通过。
func (s *Server) auditVerify(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	chain, err := s.loadAuditChain(ctx)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ok, at := verifyAuditChain(chain)
	if !ok {
		writeJSON(w, 200, map[string]any{"ok": false, "broken_at": at, "reason": "chain hash/link mismatch", "length": len(chain)})
		return
	}
	headRaw := s.setting(ctx, "audit.head", "")
	if headRaw == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "reason": "signed head missing — cannot rule out end-truncation or forward-rewrite", "length": len(chain)})
		return
	}
	var head auditHead
	if err := json.Unmarshal([]byte(headRaw), &head); err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "reason": "signed head corrupt", "length": len(chain)})
		return
	}
	pub, _, err := s.auditKey()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !verifyAuditHead(head, chain, pub) {
		writeJSON(w, 200, map[string]any{"ok": false, "reason": "signed head does not match chain (end-truncation or rewrite)", "length": len(chain), "head_length": head.Length})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "length": len(chain), "tip_hash": head.TipHash, "verified_at": time.Now().UTC()})
}

// auditHead: GET /api/audit/head — 公开核验材料(签名头 + 公钥)。
// 私钥绝不出现。外部审计者可据此离线核验链副本。
func (s *Server) auditHead(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	headRaw := s.setting(ctx, "audit.head", "")
	if headRaw == "" {
		// 尚无事件: 给创世头(空链也可核验)。
		chain, _ := s.loadAuditChain(ctx)
		_, priv, err := s.auditKey()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		head := signAuditHead(chain, priv)
		writeJSON(w, 200, head)
		return
	}
	var head auditHead
	if err := json.Unmarshal([]byte(headRaw), &head); err != nil {
		writeErr(w, 500, "signed head corrupt")
		return
	}
	writeJSON(w, 200, head)
}

// ---------- 业务挂点(裁决类事件) ----------

// auditFindingStatus: 人工状态变更入链(patchFinding 调用)。
func (s *Server) auditFindingStatus(ctx context.Context, fid, status, by string) {
	taskID, _ := s.findingTask(ctx, fid)
	s.appendAudit(ctx, taskID, "finding_status", map[string]any{
		"finding_id": fid, "status": status, "by": by,
	})
}

// auditSkepticVerdict: skeptic 裁决入链, 带证据内容摘要 ——
// 裁决与证据绑定: 事后改证据文本, 摘要对不上即可发现。
func (s *Server) auditSkepticVerdict(ctx context.Context, taskID, fid string, res skepticResult) {
	digest := s.skepticEvidenceDigest(ctx, fid)
	s.appendAudit(ctx, taskID, "skeptic_verdict", map[string]any{
		"finding_id": fid, "verdict": res.Verdict, "reason": res.Reason,
		"probes": res.Probes, "evidence_digest": digest,
	})
}

// skepticEvidenceDigest: 该发现全部绑定证据的 (traffic_id, role, url,
// status_code, resp_body) 归一化摘要。排序保证稳定。
func (s *Server) skepticEvidenceDigest(ctx context.Context, fid string) string {
	rows, err := s.pool.Query(ctx, `
		SELECT b.traffic_id, b.role, t.url, t.status_code, t.resp_body
		FROM finding_traffic_bindings b JOIN traffic t ON t.id=b.traffic_id
		WHERE b.finding_id=$1 ORDER BY b.traffic_id`, fid)
	if err != nil {
		return ""
	}
	defer rows.Close()
	var parts []string
	for rows.Next() {
		var tid int64
		var role, url string
		var code int
		var body string
		if rows.Scan(&tid, &role, &url, &code, &body) == nil {
			parts = append(parts, fmt.Sprintf("%d\x00%s\x00%s\x00%d\x00%s", tid, role, url, code, body))
		}
	}
	sort.Strings(parts)
	h := sha256.Sum256([]byte(strings.Join(parts, "\x01")))
	return hex.EncodeToString(h[:])
}

// auditEvidenceBinding: 证据绑定/解绑入链(evidence_binding.go 调用)。
func (s *Server) auditEvidenceBinding(ctx context.Context, taskID, fid string, trafficID int64, role, action string) {
	s.appendAudit(ctx, taskID, "evidence_binding", map[string]any{
		"finding_id": fid, "traffic_id": trafficID, "role": role, "action": action,
	})
}

// auditApprovalDecision: 审批决定入链(decideApproval 调用)。
func (s *Server) auditApprovalDecision(ctx context.Context, approvalID, decision, by string) {
	var taskID string
	_ = s.pool.QueryRow(ctx, `SELECT task_id FROM approvals WHERE id=$1`, approvalID).Scan(&taskID)
	s.appendAudit(ctx, taskID, "approval_decision", map[string]any{
		"approval_id": approvalID, "decision": decision, "by": by,
	})
}

// auditSkepticGrant: scope 授予/撤销入链(skeptic.go 调用)。
func (s *Server) auditSkepticGrant(ctx context.Context, taskID, fid, grantID, action string) {
	s.appendAudit(ctx, taskID, "skeptic_scope_grant", map[string]any{
		"finding_id": fid, "grant_id": grantID, "action": action,
	})
}