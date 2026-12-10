package server

import (
	"crypto/ed25519"
	"encoding/hex"
	"strings"
	"testing"
)

// ★ 哈希链审计账本离线契约(借鉴 Luffy ledger/head, 判定纯函数化)。
//
// 威胁模型(与 Luffy ADR D6 同构):
//   - 改单条记录 → 该条 hash 与链上记录不符;
//   - 重排/抽条 → prev_hash 断链;
//   - 末尾截断 → 签名头与链尾不符;
//   - 前向重写(整链重建) → 签名头验不过(攻击者没有私钥)。
// 判定不依赖 PG/网络; 签名用真实 Ed25519。

func TestAuditChainLinkAndTamper(t *testing.T) {
	rows := []auditRow{
		{Seq: 1, Kind: "finding_status", Payload: `{"finding_id":"f1","status":"confirmed"}`},
		{Seq: 2, Kind: "skeptic_verdict", Payload: `{"finding_id":"f1","verdict":"verified_tp"}`},
		{Seq: 3, Kind: "approval_decision", Payload: `{"approval_id":"a1","decision":"approved"}`},
	}
	chain := buildAuditChain(rows)
	if len(chain) != 3 {
		t.Fatalf("chain must cover every row, got %d", len(chain))
	}
	if chain[0].PrevHash != auditGenesisHash {
		t.Error("first row must link to the genesis hash")
	}
	for i := 1; i < len(chain); i++ {
		if chain[i].PrevHash != chain[i-1].Hash {
			t.Errorf("row %d must link to the previous hash", i+1)
		}
	}
	if ok, _ := verifyAuditChain(chain); !ok {
		t.Error("intact chain must verify")
	}
	// 改单条 payload → 必须检出。
	tampered := append([]auditRow(nil), chain...)
	tampered[1].Payload = `{"finding_id":"f1","verdict":"verified_fp"}`
	if ok, at := verifyAuditChain(tampered); ok || at != 2 {
		t.Errorf("payload tamper must be detected at seq 2, got ok=%v at=%d", ok, at)
	}
	// 抽条(重排) → 断链必须检出。
	reordered := []auditRow{chain[0], chain[2], chain[1]}
	if ok, _ := verifyAuditChain(reordered); ok {
		t.Error("reordering must break the chain")
	}
}

// 签名头: 防前向重写与末尾截断。私钥只在内存/本机文件, 公钥可公开核验。
func TestAuditHeadSignature(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	rows := []auditRow{
		{Seq: 1, Kind: "finding_status", Payload: `{"a":1}`},
		{Seq: 2, Kind: "skeptic_verdict", Payload: `{"b":2}`},
	}
	chain := buildAuditChain(rows)
	head := signAuditHead(chain, priv)
	if !verifyAuditHead(head, chain, pub) {
		t.Fatal("signed head must verify against the intact chain")
	}
	// 末尾截断: 链少一条 → 头验不过。
	if verifyAuditHead(head, chain[:1], pub) {
		t.Error("end-truncation must be detected by the signed head")
	}
	// 前向重写: 攻击者重建整链但拿不到私钥 → 用别的 key 签的头验不过。
	_, evilPriv, _ := ed25519.GenerateKey(nil)
	evilRows := []auditRow{{Seq: 1, Kind: "finding_status", Payload: `{"a":999}`}}
	evilChain := buildAuditChain(evilRows)
	evilHead := signAuditHead(evilChain, evilPriv)
	if verifyAuditHead(evilHead, evilChain, pub) {
		t.Error("forward-rewrite with a different key must not verify against the pinned public key")
	}
	// 头里的链尾 hash/长度必须与链一致(形状契约)。
	if head.TipHash != chain[len(chain)-1].Hash || head.Length != len(chain) {
		t.Error("head must pin the tip hash and length")
	}
}

// 空链也要可验证(创世头), 不得 panic 或伪造。
func TestAuditEmptyChain(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	chain := buildAuditChain(nil)
	head := signAuditHead(chain, priv)
	if !verifyAuditHead(head, chain, pub) {
		t.Error("empty chain with genesis head must verify")
	}
	if head.Length != 0 || head.TipHash != auditGenesisHash {
		t.Error("empty head must pin genesis")
	}
}

// 载荷归一化: 链上 hash 必须对同一语义载荷稳定(键序无关),
// 否则 JSON 序列化抖动会制造假断链。
func TestAuditPayloadCanonical(t *testing.T) {
	a := auditCanonicalPayload(`{"b":2,"a":1}`)
	b := auditCanonicalPayload(`{"a":1,"b":2}`)
	if a != b {
		t.Error("canonical payload must be key-order independent")
	}
	if strings.Contains(a, " ") {
		t.Error("canonical payload must be compact")
	}
	// 非法 JSON 原样保留(不静默丢弃证据), 但必须是确定性的。
	if auditCanonicalPayload("not json") != "not json" {
		t.Error("non-JSON payload must be preserved verbatim")
	}
	_ = hex.EncodeToString
}
