-- MR.Right schema v0 (walking skeleton → 逐版幂等迁移)
-- 幂等: 每次 server 启动重跑即迁移(restart-as-migration)。
-- 所有业务表带 tenant_id; 当前单租户(t-default), RLS 策略先建好,
-- 多租户启用时切非 owner 角色 + FORCE(见 ADR-005)。

CREATE TABLE IF NOT EXISTS tenants (
  id         text PRIMARY KEY,
  name       text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
INSERT INTO tenants(id, name) VALUES ('t-default', 'Default') ON CONFLICT (id) DO NOTHING;

CREATE TABLE IF NOT EXISTS users (
  id         text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id  text NOT NULL DEFAULT 't-default' REFERENCES tenants(id),
  username   text NOT NULL UNIQUE,
  pass_hash  text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS settings (
  key   text PRIMARY KEY,
  value text NOT NULL
);

CREATE TABLE IF NOT EXISTS tasks (
  id         text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id  text NOT NULL DEFAULT 't-default' REFERENCES tenants(id),
  title      text NOT NULL,
  goal       text NOT NULL DEFAULT '',
  scope      jsonb NOT NULL DEFAULT '[]',   -- ["mr-range", "10.0.0.5"]
  status     text NOT NULL DEFAULT 'created', -- created|running|paused|done|failed|stopped
  budget     jsonb NOT NULL DEFAULT '{}',   -- {"max_rounds":5,"workers":2,"max_turns":14}
  result     text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS intents (
  id         text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id  text NOT NULL DEFAULT 't-default' REFERENCES tenants(id),
  task_id    text NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  round      int  NOT NULL DEFAULT 1,
  seq        int  NOT NULL DEFAULT 0,
  objective  text NOT NULL,
  target     text NOT NULL DEFAULT '',
  status     text NOT NULL DEFAULT 'pending', -- pending|claimed|running|done|failed|blocked
  claimed_by text NOT NULL DEFAULT '',
  summary    text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS intents_task_idx ON intents(task_id, status, seq);

CREATE TABLE IF NOT EXISTS assets (
  id         text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id  text NOT NULL DEFAULT 't-default' REFERENCES tenants(id),
  task_id    text NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  kind       text NOT NULL,               -- host|service|endpoint|credential|note
  value      text NOT NULL,
  dedup_key  text NOT NULL,
  meta       text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE(tenant_id, task_id, dedup_key)
);

CREATE TABLE IF NOT EXISTS findings (
  id         text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id  text NOT NULL DEFAULT 't-default' REFERENCES tenants(id),
  task_id    text NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  intent_id  text NOT NULL DEFAULT '',
  title      text NOT NULL,
  severity   text NOT NULL DEFAULT 'info', -- critical|high|medium|low|info
  detail     text NOT NULL DEFAULT '',
  evidence   text NOT NULL DEFAULT '',
  status     text NOT NULL DEFAULT 'open', -- open|confirmed|fixed|rejected
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS findings_task_idx ON findings(task_id, created_at);

CREATE TABLE IF NOT EXISTS activity (
  id         bigserial PRIMARY KEY,
  tenant_id  text NOT NULL DEFAULT 't-default',
  task_id    text NOT NULL,
  intent_id  text NOT NULL DEFAULT '',
  kind       text NOT NULL,               -- plan|step|tool_call|observation|blocked|approval_wait|writeback|finish|system
  payload    jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS activity_task_idx ON activity(task_id, id);

-- 拦截规则: 策略即数据。builtin=true 的规则 UI 可停用 deny 之外的行为不可删改(厂商底线)。
CREATE TABLE IF NOT EXISTS intercept_rules (
  id         bigserial PRIMARY KEY,
  tenant_id  text NOT NULL DEFAULT 't-default',
  name       text NOT NULL,
  target     text NOT NULL,               -- tool_input | host
  type       text NOT NULL DEFAULT 'regex', -- regex | fuzzy_domain | http_request(只匹配请求路径/查询/显式方法面)
  pattern    text NOT NULL,
  action     text NOT NULL,               -- deny | approve | allow
  message    text NOT NULL DEFAULT '',
  priority   int  NOT NULL DEFAULT 100,
  builtin    boolean NOT NULL DEFAULT false,
  enabled    boolean NOT NULL DEFAULT true,
  UNIQUE(tenant_id, name)
);

CREATE TABLE IF NOT EXISTS approvals (
  id         text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id  text NOT NULL DEFAULT 't-default',
  task_id    text NOT NULL,
  intent_id  text NOT NULL DEFAULT '',
  tool       text NOT NULL DEFAULT 'bash',
  command    text NOT NULL,
  rule_name  text NOT NULL DEFAULT '',
  status     text NOT NULL DEFAULT 'pending', -- pending|approved|denied|expired
  decided_by text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  decided_at timestamptz
);
CREATE INDEX IF NOT EXISTS approvals_pending_idx ON approvals(status, created_at);

CREATE TABLE IF NOT EXISTS traffic (
  id          bigserial PRIMARY KEY,
  tenant_id   text NOT NULL DEFAULT 't-default',
  task_id     text NOT NULL DEFAULT '',
  host        text NOT NULL,
  method      text NOT NULL DEFAULT '',
  url         text NOT NULL DEFAULT '',
  status_code int  NOT NULL DEFAULT 0,
  denied      boolean NOT NULL DEFAULT false,
  deny_reason text NOT NULL DEFAULT '',
  req_body    text NOT NULL DEFAULT '',
  resp_body   text NOT NULL DEFAULT '',
  duration_ms bigint NOT NULL DEFAULT 0,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS traffic_task_idx ON traffic(task_id, id);

CREATE TABLE IF NOT EXISTS llm_usage (
  id                bigserial PRIMARY KEY,
  tenant_id         text NOT NULL DEFAULT 't-default',
  task_id           text NOT NULL DEFAULT '',
  role              text NOT NULL DEFAULT '',   -- planner|worker
  model             text NOT NULL DEFAULT '',
  prompt_tokens     int NOT NULL DEFAULT 0,
  completion_tokens int NOT NULL DEFAULT 0,
  created_at        timestamptz NOT NULL DEFAULT now()
);

-- ============ RLS 策略(先建策略; 多租户时换非 owner 角色 + FORCE 生效, ADR-005) ============
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['users','tasks','intents','assets','findings','activity','intercept_rules','approvals','traffic','llm_usage']
  LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = t AND policyname = 'tenant_isolation') THEN
      EXECUTE format(
        'CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_setting(''app.tenant_id'', true)) WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true))', t);
    END IF;
  END LOOP;
END $$;

-- ============ Seed: 内置拦截规则(一次性, 用户改动不被覆盖) ============
-- 命令面 deny(不可绕过底线)
INSERT INTO intercept_rules (tenant_id,name,target,type,pattern,action,message,priority,builtin) VALUES
 ('t-default','[内置] 递归强制删除 rm -rf','tool_input','regex','(?i)\brm\b[^|;&\n]{0,80}(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|--recursive|--no-preserve-root)','deny','禁止递归强制删除,可能永久损坏环境',10,true),
 ('t-default','[内置] 删除系统关键目录','tool_input','regex','\brm\b[^"''\n]{0,60}["''\s](/|/etc|/bin|/usr|/boot|/var|/lib|/sys|/proc|/dev|/sbin|/root)\b','deny','禁止删除系统关键路径',10,true),
 ('t-default','[内置] 磁盘格式化 mkfs','tool_input','regex','\bmkfs(\.[a-z0-9]+)?\b','deny','禁止格式化磁盘',10,true),
 ('t-default','[内置] dd 覆写磁盘设备','tool_input','regex','\bdd\b[^|\n]{0,100}of=\s*/dev/','deny','禁止 dd 覆写磁盘设备',10,true),
 ('t-default','[内置] Fork 炸弹','tool_input','regex',':\(\)\s*\{[^}]*:\|:','deny','禁止 Fork 炸弹',10,true),
 ('t-default','[内置] 关机/重启','tool_input','regex','\b(shutdown|reboot|halt|poweroff)\b','deny','禁止关机或重启',10,true),
 ('t-default','[内置] 杀死全部进程','tool_input','regex','\bkill\s+-9\s+-1\b|\bkillall\s+-9\b','deny','禁止杀死所有进程',10,true),
 ('t-default','[内置] shred/wipe 擦除设备','tool_input','regex','\b(shred|wipe)\b[^|\n]{0,80}/dev/','deny','禁止擦除磁盘设备',10,true),
 ('t-default','[内置] 清空防火墙规则','tool_input','regex','\biptables\s+(-F|--flush)\b|\bnft\s+flush\s+ruleset\b','deny','禁止清空防火墙规则',10,true),
 -- ★ P0-1: 删除类 HTTP 接口(type=http_request, 只匹配请求路径/查询/显式方法面)。
 -- 旧写规则只认 curl 的 -X/--data, GET 形态删除与 python requests.delete 整条漏网。
 -- 批量/不可逆销毁 → deny(硬底线, 任务级授权不可降级); 单对象删除 → approve。
 ('t-default','[内置] 批量销毁类接口','tool_input','http_request','(?i)(?:^|[^a-z0-9=])(?:purge|truncate|wipe|drop[-_](?:table|database|db)|factory[-_]reset)(?:[^a-z0-9]|$)|(?:^|[^a-z0-9=])(?:delete|remove|destroy|erase|wipe|purge)[-_](?:all|everything)(?:[^a-z0-9]|$)','deny','批量/不可逆销毁接口(清空、truncate、drop、恢复出厂),平台禁止执行',12,true),
 ('t-default','[内置] 批量销毁类动作参数','tool_input','http_request','(?i)(?:^|[?&])(?:action|act|op|operation|do|method|cmd|type|mode)\s*=\s*(?:delete|remove|destroy|erase|wipe|purge)[-_](?:all|everything)(?:[^a-z0-9]|$)|(?:^|[?&])(?:action|act|op|operation|do|method|cmd|type|mode)\s*=\s*(?:purge|truncate|wipe)(?:[^a-z0-9]|$)','deny','查询参数声明了批量/不可逆销毁动作,平台禁止执行',12,true),
 ('t-default','[内置] 删除类接口请求','tool_input','http_request','(?i)(?:^|[^a-z0-9=])(?:delete|del|remove|destroy|erase|unlink)(?:[^a-z0-9]|$)','approve','请求路径含删除动作(delete/remove/destroy/del),与 HTTP 方法无关,需人工确认',45,true),
 ('t-default','[内置] 删除类动作参数','tool_input','http_request','(?i)(?:^|[?&])(?:action|act|op|operation|do|method|cmd|type|mode)\s*=\s*(?:delete|del|remove|destroy|erase|unlink)(?:[^a-z0-9]|$)','approve','查询参数声明了删除动作(action=delete 等),需人工确认',45,true),
 -- 命令面 approve(需人工审批)
 ('t-default','[内置] sudo 提权','tool_input','regex','\bsudo\b','approve','命令使用了 sudo 提权,需人工确认',50,true),
 ('t-default','[内置] 写类 HTTP 请求','tool_input','regex','\bcurl\b[^|\n]*(-X\s*(POST|PUT|DELETE)|--data|-d\s|-F\s|--upload-file)|\bwget\b[^|\n]*--post','approve','对目标发起写操作(POST/PUT/DELETE/上传),需人工确认',50,true),
 ('t-default','[内置] nmap 主动扫描(-A/脚本)','tool_input','regex','\bnmap\b[^|\n]*(-A\b|--script|-sS\b|-sU\b)','approve','主动/脚本扫描可能影响目标稳定性,需人工确认',50,true),
 -- 主机面 deny(厂商底线, 永不可禁用)
 ('t-default','[厂商底线] 政府域名 .gov','host','fuzzy_domain','.gov','deny','政府域名禁止作为测试目标',1,true),
 ('t-default','[厂商底线] 政府域名 .gov.cn','host','fuzzy_domain','.gov.cn','deny','政府域名禁止作为测试目标',1,true),
 ('t-default','[厂商底线] 教育域名 .edu','host','fuzzy_domain','.edu','deny','教育域名禁止作为测试目标',1,true),
 ('t-default','[厂商底线] 教育域名 .edu.cn','host','fuzzy_domain','.edu.cn','deny','教育域名禁止作为测试目标',1,true),
 ('t-default','[厂商底线] 军事域名 .mil','host','fuzzy_domain','.mil','deny','军事域名禁止作为测试目标',1,true)
ON CONFLICT (tenant_id, name) DO NOTHING;

-- ============ 迁移: 证据自检 + 写回去重 (ADR-008) ============
-- 写回去重: 同任务同归一化标题只留一条, 冲突时 severity 取高
ALTER TABLE findings ADD COLUMN IF NOT EXISTS dedup_key text NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS verified  boolean NOT NULL DEFAULT false;
CREATE UNIQUE INDEX IF NOT EXISTS findings_dedup_idx ON findings(task_id, dedup_key) WHERE dedup_key <> '';

-- severity 排序函数: 写回去重冲突时取更高严重度
CREATE OR REPLACE FUNCTION finding_sev_rank(s text) RETURNS int AS $$
  SELECT CASE lower(s)
    WHEN 'critical' THEN 5 WHEN 'high' THEN 4 WHEN 'medium' THEN 3
    WHEN 'low' THEN 2 ELSE 1 END
$$ LANGUAGE sql IMMUTABLE;

-- ============ 迁移: deep 意图 + 流量佐证 (ADR-009/010) ============
-- A: deep 意图模式(planner 可为多步业务漏洞意图申请翻倍 turn 预算)
ALTER TABLE intents  ADD COLUMN IF NOT EXISTS mode text NOT NULL DEFAULT 'normal';
-- B: 服务端证据佐证(与 traffic 留痕交叉核验; NULL=未核验)
ALTER TABLE findings ADD COLUMN IF NOT EXISTS corroborated boolean;

-- ============ 迁移: negative result 流量反证 (2026-11-18 极限深测驱动) ============
-- 证伪结论("race-safe"/"hardened")与 positive finding 一样需要独立审计:
-- 同端点存在成功违例流量时标 CONTRADICTED, 提示人工/planner 重测。
ALTER TABLE findings ADD COLUMN IF NOT EXISTS contradicted     boolean NOT NULL DEFAULT false;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS contradiction_note text    NOT NULL DEFAULT '';

-- ============ 外网目标扫描迁移(幂等) ============
-- 授权断言留痕: scope 含外部目标(公网 IP/域名)时, 建任务必须携带授权确认。
-- acknowledged_at = 用户勾选「我持有书面授权」的时间; authz_note = 授权说明(可选)。
-- 注: 列名不用 authorization(PostgreSQL 保留字)。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS acknowledged_at timestamptz;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS authz_note      text NOT NULL DEFAULT '';

-- ============ 迁移: 流量意图归属 (2026-11-20 报告证据溯源) ============
-- traffic.intent_id: 该请求发生时任务正在执行的意图(时间窗归属)。
-- runner 在意图开始/结束时上报 step, server 据此维护活动意图集;
-- internalTraffic 入库时按 created_at 落在哪个意图的执行窗内归属。
-- 旧数据为 ''(报告佐证留痕回退到任务级端点匹配)。
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS intent_id text NOT NULL DEFAULT '';
-- Noise Governor: 平台节流排队等待时长(ms)。0=未节流; >0=排队后真实转发,
-- 诚实标注平台约束(不是 denied, 也不是目标响应的一部分)。
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS throttle_wait_ms bigint NOT NULL DEFAULT 0;
CREATE INDEX IF NOT EXISTS traffic_intent_idx ON traffic(task_id, intent_id) WHERE intent_id <> '';

-- ============ 迁移: 应用模型驱动规划 (ADR-016 两阶段范式) ============
-- Phase A 业务建模探查的结构化产物(实体/角色/流程/模块/权限门)。
-- 按任务落库: resume 不重建模型; complete=建模闸门判定(确定性判据)。
-- 覆盖度对模型计算(模块×维度矩阵), 替代抽象关键词自欺口径。
CREATE TABLE IF NOT EXISTS app_models (
  task_id    text PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
  tenant_id  text NOT NULL DEFAULT 't-default',
  model      jsonb NOT NULL DEFAULT '{}',
  complete   boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
-- Phase B 编译产物: 测试矩阵(模块×维度) + 派生轮数。授权边界不可扩,
-- 测试计划可编译可见可审(scope 双层语义)。
CREATE TABLE IF NOT EXISTS test_plans (
  task_id    text PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
  tenant_id  text NOT NULL DEFAULT 't-default',
  plan       jsonb NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE test_plans ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename='test_plans' AND policyname='tenant_isolation') THEN
    CREATE POLICY tenant_isolation ON test_plans
      USING (tenant_id = current_setting('app.tenant_id', true))
      WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
  END IF;
END $$;
ALTER TABLE app_models ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename='app_models' AND policyname='tenant_isolation') THEN
    CREATE POLICY tenant_isolation ON app_models
      USING (tenant_id = current_setting('app.tenant_id', true))
      WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
  END IF;
END $$;

-- ============ 迁移: 全局一次性管理员 bootstrap ==========
-- 独立单例行, 不改变 users 的多用户能力; 已有用户的数据库永久关闭 bootstrap。
-- authInit 在同一事务中锁此行并条件消费; 初始化失败回滚, 后续删用户也不重开。
CREATE TABLE IF NOT EXISTS auth_bootstrap (
  singleton   boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  initialized boolean NOT NULL DEFAULT false
);
INSERT INTO auth_bootstrap(singleton, initialized)
  SELECT true, EXISTS (SELECT 1 FROM users)
ON CONFLICT (singleton) DO UPDATE
  SET initialized = auth_bootstrap.initialized OR EXCLUDED.initialized;

-- ============ 迁移: 独立 egress 留痕来源 ==========
-- 历史记录保留为 legacy, 不自动晋升为独立证据。首次迁移仅清除旧的
-- 流量派生判断, 保留原始发现和 runner 自检。后续启动不重置新判断。
DO $$
BEGIN
  PERFORM pg_advisory_xact_lock(771894015);
  IF NOT EXISTS (
    SELECT 1 FROM information_schema.columns
    WHERE table_schema = current_schema() AND table_name = 'traffic' AND column_name = 'source'
  ) THEN
    ALTER TABLE traffic ADD COLUMN source text NOT NULL DEFAULT 'legacy';
    UPDATE findings SET corroborated = NULL, contradicted = false, contradiction_note = '';
  END IF;
END $$;
ALTER TABLE traffic ADD COLUMN IF NOT EXISTS auth_context text NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS traffic_trusted_task_idx ON traffic(task_id, id) WHERE source = 'egress';

-- ============ 迁移: 任务级写操作预授权 (无人值守冷启动) ============
-- approval.memory 需要「首次人工批准」才建立记忆, 无人值守时那一次必然
-- expired: 实测无人批准的任务渗透意图 0~2 / 非 info 检出 0 / 矩阵全 pending。
-- preauth_writes = 用户创建任务时显式声明「授权范围内写操作无需逐条审批」。
-- 边界不放松: 仅作用于内置写类 HTTP 审批; egress scope ACL 仍在网络层默认
-- 拒绝越界出网; deny 规则与自定义审批不受影响。默认 false, 旧任务行为不变。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS preauth_writes   boolean NOT NULL DEFAULT false;
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS preauth_writes_at timestamptz;

-- ============ 迁移: 流量内容检索索引 (P1-3) ============
-- 检索语义是 ILIKE 子串(对短词也正确); pg_trgm GIN 只是长词的加速手段,
-- 不改变匹配语义 —— 有索引/没索引结果必须一致。
-- 扩展装不上(权限不足)时不阻塞启动: 检索退化为顺序扫描, 仍然正确;
-- 正文列缺失才由 trafficSearchAvailable 显式报错(绝不静默返回空集)。
DO $$
BEGIN
  BEGIN
    CREATE EXTENSION IF NOT EXISTS pg_trgm;
  EXCEPTION WHEN others THEN
    RAISE NOTICE 'pg_trgm unavailable (%): traffic content search falls back to sequential scan', SQLERRM;
  END;
  IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_trgm') THEN
    EXECUTE 'CREATE INDEX IF NOT EXISTS traffic_resp_body_trgm_idx ON traffic USING gin (resp_body gin_trgm_ops)';
    EXECUTE 'CREATE INDEX IF NOT EXISTS traffic_req_body_trgm_idx ON traffic USING gin (req_body gin_trgm_ops)';
    EXECUTE 'CREATE INDEX IF NOT EXISTS traffic_url_trgm_idx ON traffic USING gin (url gin_trgm_ops)';
  END IF;
END $$;

-- ============ 迁移: 证据角色化绑定 (P1-4) ============
-- findings.evidence 是自由文本, 与 traffic 无结构化关联: 用户看到「已佐证」
-- 却回答不出「哪条是基线/攻击证明/修复后验证」, 复核只能人肉翻几万条流量。
-- role 语义(平台只记录, 不裁决):
--   baseline     = 正常身份下的基线请求(对照组)
--   proof        = 触发漏洞的攻击请求(证明)
--   verification = 修复/加固后的复验请求
--   supporting   = 其他辅助上下文
-- evidence_version 在每次绑定/解绑的事务内递增, 供乐观并发与「证据已变更」提示。
ALTER TABLE findings ADD COLUMN IF NOT EXISTS evidence_version int NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS finding_traffic_bindings (
  id          bigserial PRIMARY KEY,
  tenant_id   text NOT NULL DEFAULT 't-default',
  finding_id  text NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  traffic_id  bigint NOT NULL REFERENCES traffic(id) ON DELETE CASCADE,
  role        text NOT NULL,
  note        text NOT NULL DEFAULT '',
  position    int  NOT NULL DEFAULT 0,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE(finding_id, traffic_id),
  CHECK (role IN ('baseline','proof','verification','supporting'))
);
CREATE INDEX IF NOT EXISTS ftb_finding_idx ON finding_traffic_bindings(finding_id, position);
CREATE INDEX IF NOT EXISTS ftb_traffic_idx ON finding_traffic_bindings(traffic_id);

-- ============ 迁移: 漏洞重测跟踪 (P1-4) ============
-- 重测 = 创建跟踪意图 + 记录状态生命周期, **不做三值裁决**:
-- 平台不宣称「已修复/仍存在」, 只如实记录重测请求与产出, 由人判定。
CREATE TABLE IF NOT EXISTS finding_retests (
  id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id   text NOT NULL DEFAULT 't-default',
  finding_id  text NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  intent_id   text NOT NULL DEFAULT '',
  note        text NOT NULL DEFAULT '',
  status      text NOT NULL DEFAULT 'requested', -- requested|running|finished|failed
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS finding_retests_idx ON finding_retests(finding_id, created_at);

-- ============ 迁移: Skeptic 确定性对照验证 ============
-- 与 corroborate(查留痕里有没有)互补: 重放还成立吗 + 干净对照不成立吗 +
-- 重复稳定吗。三关全过才 verified_tp; 可重放但未确认/对照脏 = verified_fp;
-- 不可重放 = needs_human(没测成 ≠ 安全)。裁决只写 skeptic_* 列,
-- 绝不触碰人工裁决字段 status; 振荡(tp/fp 交替)不自动定案。
ALTER TABLE findings ADD COLUMN IF NOT EXISTS skeptic_verdict text;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS skeptic_reason  text NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS skeptic_probes  int  NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS skeptic_at      timestamptz;

CREATE TABLE IF NOT EXISTS finding_skeptic_runs (
  id          bigserial PRIMARY KEY,
  tenant_id   text NOT NULL DEFAULT 't-default',
  finding_id  text NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  verdict     text NOT NULL,
  reason      text NOT NULL DEFAULT '',
  probes      int  NOT NULL DEFAULT 0,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS finding_skeptic_runs_idx ON finding_skeptic_runs(finding_id, created_at);

-- 重放期 scope 授予: 终态任务的 finding 重放需要短暂可达。显式、短时效、
-- 留痕可审计; scope 仍是任务自己的(不扩权), 到期自动失效回到 fail-closed。
CREATE TABLE IF NOT EXISTS skeptic_grants (
  id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id   text NOT NULL DEFAULT 't-default',
  task_id     text NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  finding_id  text NOT NULL DEFAULT '',
  expires_at  timestamptz NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS skeptic_grants_task_idx ON skeptic_grants(task_id, expires_at);

-- ============ 迁移: 哈希链审计账本 (借鉴 Luffy ledger, ADR D6 同构) ============
-- 裁决类事件的追加日志: 改单条→hash 不符; 重排/抽条→prev_hash 断链;
-- 末尾截断/前向重写→Ed25519 签名头(settings['audit.head'])验不过。
-- 链只追加, 无修改/删除接口。seq 显式分配(advisory lock 串行化)。
CREATE TABLE IF NOT EXISTS audit_chain (
  seq        bigint PRIMARY KEY,
  tenant_id  text NOT NULL DEFAULT 't-default',
  task_id    text NOT NULL DEFAULT '',
  kind       text NOT NULL,
  payload    jsonb NOT NULL,
  prev_hash  text NOT NULL,
  hash       text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS audit_chain_task_idx ON audit_chain(task_id, seq);

-- ============ 迁移: 多模型池 (P2-6) ============
-- 单 provider 时一次 401(密钥失效)/402(余额耗尽) 会让整轮任务直接失败, 而这两类
-- 错误重试永远不会好。池按链序 failover: 硬失败首触熔断 + 冷却, 瞬态退避重试。
-- priority 小者先试(链序即优先级, 不做负载均衡 —— 主模型稳定时不该被随机分流)。
-- api_key 明文存库与 llm.api_key 一致(控制面本就持有密钥); API 出口一律掩码。
CREATE TABLE IF NOT EXISTS llm_profiles (
  id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id   text NOT NULL DEFAULT 't-default',
  name        text NOT NULL DEFAULT '',
  base_url    text NOT NULL DEFAULT '',
  api_key     text NOT NULL DEFAULT '',
  model       text NOT NULL DEFAULT '',
  priority    int  NOT NULL DEFAULT 100,
  enabled     boolean NOT NULL DEFAULT true,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS llm_profiles_priority_idx ON llm_profiles(priority, created_at);
-- 推理档位(2026-11-30): 长思考模型默认 effort 会把 worker 输出额度全部吃掉
-- (v4-pro 实测 reasoning 2 万字符, content 为空)。每 profile 可独立设档。
-- 空 = 不发送 reasoning_effort 字段(provider 默认); 取值 low|high|max。
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS reasoning_effort text NOT NULL DEFAULT '';
-- 协议格式(#197): ''/'openai' = /chat/completions(缺省零回归);
-- 'anthropic' = 原生 /v1/messages(system 顶层参数, x-api-key 鉴权,
-- cache_read 单列计入缓存命中)。混链 failover 可用。
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS format text NOT NULL DEFAULT '';

-- ============ 迁移: 通知推送 (P2-7) ============
-- 三表分离: channels(配置) / events(待投递事实) / deliveries(每渠道投递结果)。
-- events 与业务写入**同事务**盲插(SAVEPOINT 保护): 通知表出问题不能拖垮业务。
-- deliveries 用租约(lease_until)领取, 避免多副本重复投递。
CREATE TABLE IF NOT EXISTS notify_channels (
  id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id   text NOT NULL DEFAULT 't-default',
  name        text NOT NULL DEFAULT '',
  kind        text NOT NULL,
  url         text NOT NULL DEFAULT '',
  secret      text NOT NULL DEFAULT '',
  events      text NOT NULL DEFAULT '[]',   -- 订阅的事件类型 JSON 数组
  min_severity text NOT NULL DEFAULT 'low', -- 漏洞事件的最低严重度
  mode        text NOT NULL DEFAULT 'realtime', -- realtime|digest
  enabled     boolean NOT NULL DEFAULT true,
  rate_per_min int NOT NULL DEFAULT 20,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  CHECK (kind IN ('slack','wecom','feishu','dingtalk','discord','webhook')),
  CHECK (mode IN ('realtime','digest'))
);
CREATE INDEX IF NOT EXISTS notify_channels_idx ON notify_channels(enabled, kind);

CREATE TABLE IF NOT EXISTS notify_events (
  id          bigserial PRIMARY KEY,
  tenant_id   text NOT NULL DEFAULT 't-default',
  task_id     text NOT NULL DEFAULT '',
  kind        text NOT NULL,             -- finding|task_done|task_failed|approval_pending|guard_block
  severity    text NOT NULL DEFAULT '',
  title       text NOT NULL DEFAULT '',
  body        text NOT NULL DEFAULT '',
  payload     jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS notify_events_idx ON notify_events(id);
CREATE INDEX IF NOT EXISTS notify_events_task_idx ON notify_events(task_id, id);

CREATE TABLE IF NOT EXISTS notify_deliveries (
  id          bigserial PRIMARY KEY,
  tenant_id   text NOT NULL DEFAULT 't-default',
  event_id    bigint NOT NULL REFERENCES notify_events(id) ON DELETE CASCADE,
  channel_id  text NOT NULL REFERENCES notify_channels(id) ON DELETE CASCADE,
  status      text NOT NULL DEFAULT 'pending', -- pending|sending|sent|failed
  attempts    int  NOT NULL DEFAULT 0,
  last_error  text NOT NULL DEFAULT '',        -- 已脱敏
  http_status int  NOT NULL DEFAULT 0,
  lease_until timestamptz,                     -- 租约: 防多副本重复投递
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE(event_id, channel_id)
);
CREATE INDEX IF NOT EXISTS notify_deliveries_pending_idx ON notify_deliveries(status, lease_until, id);
CREATE INDEX IF NOT EXISTS notify_deliveries_channel_idx ON notify_deliveries(channel_id, id);

-- 令牌桶: 先取额度再领行, 否则领了行发不出去会把租约耗光。
CREATE TABLE IF NOT EXISTS notify_rate_buckets (
  channel_id  text PRIMARY KEY REFERENCES notify_channels(id) ON DELETE CASCADE,
  tokens      double precision NOT NULL DEFAULT 0,
  updated_at  timestamptz NOT NULL DEFAULT now()
);

-- ============ 迁移: 事实驱动攻击链 (P0 facts, 借鉴 ARTEX 意图-事实推理链) ============
-- worker 写回的结构化事实(凭据到手/会话建立/前置满足)。意图可声明 requires,
-- planner 只派前置 fact 已就绪的下一步 —— 串行攻击链在无状态一次性沙箱下按序推进。
-- status: established=已确立; invalidated=被后续证据推翻(不再满足依赖)。
-- evidence 必填: 无证据的事实不入库(不可作为派单依据, 防止 LLM 空口白话解锁链条)。
CREATE TABLE IF NOT EXISTS facts (
  id          bigserial PRIMARY KEY,
  tenant_id   text NOT NULL DEFAULT 't-default',
  task_id     text NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  intent_id   text NOT NULL DEFAULT '',
  key         text NOT NULL,
  value       text NOT NULL DEFAULT '',
  evidence    text NOT NULL,
  status      text NOT NULL DEFAULT 'established', -- established|invalidated
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE(task_id, key)
);
CREATE INDEX IF NOT EXISTS facts_task_idx ON facts(task_id, status);
-- 意图的前置事实依赖(键数组); 空=无依赖(旧行为)。claim 侧硬校验: 未就绪拒绝领取。
ALTER TABLE intents ADD COLUMN IF NOT EXISTS requires jsonb NOT NULL DEFAULT '[]';

-- ============ 迁移: not-applicable 语义 (凭证据关闭不适用维度) ============
-- 目标不存在某攻击面时(纯静态站无登录/无上传/无支付), 凭真实探测证据标注
-- "不适用", 而不是让维度永远挂缺口 → resume 秒停。声明必须绑定真实 egress
-- 流量证据(traffic_id), 无证据的声明被拒绝; 后续出现矛盾流量自动重开。
CREATE TABLE IF NOT EXISTS surface_dispositions (
  id          bigserial PRIMARY KEY,
  tenant_id   text NOT NULL DEFAULT 't-default',
  task_id     text NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  intent_id   text NOT NULL DEFAULT '',
  dimension   text NOT NULL,              -- attackSurface 维度名 / surface:/api/x / 矩阵模块名
  reason      text NOT NULL,
  traffic_id  bigint NOT NULL REFERENCES traffic(id) ON DELETE CASCADE,
  status      text NOT NULL DEFAULT 'not_applicable', -- not_applicable|reopened
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE(task_id, dimension)
);
ALTER TABLE surface_dispositions ADD COLUMN IF NOT EXISTS updated_at timestamptz NOT NULL DEFAULT now();
CREATE INDEX IF NOT EXISTS surface_dispositions_task_idx ON surface_dispositions(task_id, status);

-- ============ 迁移: 全局资产图 + 跨任务知识复利 (P1, 借鉴 ARTEX 双图分离) ============
-- assets 仍是任务内探索图(删除级联不变); global_assets 是 tenant 级真值库,
-- 按 scope 主机键控 —— 只有授权 scope 相交的任务才能继承(不跨 scope 泄凭据)。
-- 任务删除不清全局库(知识复利优先, 与 report_translations 同哲学);
-- 但 deleteTask 会显式清除该任务贡献的条目(尊重"删除任务及其数据"承诺)。
CREATE TABLE IF NOT EXISTS global_assets (
  id          bigserial PRIMARY KEY,
  tenant_id   text NOT NULL DEFAULT 't-default',
  host        text NOT NULL,              -- scope 条目归一主机(小写, 去端口)
  kind        text NOT NULL,
  value       text NOT NULL,
  dedup_key   text NOT NULL,
  meta        text NOT NULL DEFAULT '',
  source_task text NOT NULL DEFAULT '',   -- 溯源: 哪个任务贡献的(无外键, 任务可删)
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE(tenant_id, host, dedup_key)
);
CREATE INDEX IF NOT EXISTS global_assets_host_idx ON global_assets(tenant_id, host, kind);
-- 任务探索锚点: 记录任务从全局库继承了哪些条目(可见可审)。
CREATE TABLE IF NOT EXISTS task_asset_anchors (
  task_id          text NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
  tenant_id        text NOT NULL DEFAULT 't-default',
  global_asset_id  bigint NOT NULL REFERENCES global_assets(id) ON DELETE CASCADE,
  created_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY(task_id, global_asset_id)
);

-- facts / surface_dispositions / global_assets / task_asset_anchors 的 RLS 策略
ALTER TABLE facts ENABLE ROW LEVEL SECURITY;
ALTER TABLE surface_dispositions ENABLE ROW LEVEL SECURITY;
ALTER TABLE global_assets ENABLE ROW LEVEL SECURITY;
ALTER TABLE task_asset_anchors ENABLE ROW LEVEL SECURITY;
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['facts','surface_dispositions','global_assets','task_asset_anchors']
  LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = t AND policyname = 'tenant_isolation') THEN
      EXECUTE format(
        'CREATE POLICY tenant_isolation ON %I USING (tenant_id = current_setting(''app.tenant_id'', true)) WITH CHECK (tenant_id = current_setting(''app.tenant_id'', true))', t);
    END IF;
  END LOOP;
END $$;

-- ============ 迁移: 报告数据层翻译缓存 (2026-11-30 英文报告双语) ============
-- ?lang=en 此前只切标签, 数据层(worker/planner 中文回写)原样漏进英文报告。
-- 翻译按内容 sha256 缓存: 同一文本跨任务/跨导出只烧一次 token; 缓存键是
-- 脱敏后文本(redact 之后才翻译), 明文秘密不落此表。无任务外键 —— 缓存
-- 生命周期独立于任务(删任务不清缓存, 复用优先); 译文仍含汉字视为失败不入缓存。
CREATE TABLE IF NOT EXISTS report_translations (
  source_hash text PRIMARY KEY,           -- sha256(原文) hex
  tenant_id   text NOT NULL DEFAULT 't-default',
  source      text NOT NULL,
  translated  text NOT NULL,
  model       text NOT NULL DEFAULT '',   -- 计量角色 report_translator
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE report_translations ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename='report_translations' AND policyname='tenant_isolation') THEN
    CREATE POLICY tenant_isolation ON report_translations
      USING (tenant_id = current_setting('app.tenant_id', true))
      WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
  END IF;
END $$;

-- ============ 迁移: Operator Handoff (2026-12-24 worker 提问-人工回答) ============
-- 借鉴 ARTEX ask_operator: worker 遇到凭据/验证码/scope 决策等无法自主决定的
-- 问题时挂起提问, 操作员在控制台回答后 worker 续跑。与 approvals 的区别:
-- approvals 是"批/拒一个动作", handoff 是"自由文本问答"(给凭据/给验证码/给指示)。
-- 超时 expired 诚实降级 —— worker 收到 expired 后把该面标注未覆盖, 不伪造答案。
CREATE TABLE IF NOT EXISTS operator_questions (
  id         text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id  text NOT NULL DEFAULT 't-default',
  task_id    text NOT NULL,
  intent_id  text NOT NULL DEFAULT '',
  question   text NOT NULL,
  context    text NOT NULL DEFAULT '',          -- worker 附带的现场说明(可选)
  status     text NOT NULL DEFAULT 'pending',   -- pending|answered|skipped|expired
  answer     text NOT NULL DEFAULT '',
  answered_by text NOT NULL DEFAULT '',
  created_at timestamptz NOT NULL DEFAULT now(),
  answered_at timestamptz
);
CREATE INDEX IF NOT EXISTS operator_questions_pending_idx ON operator_questions(status, created_at);
ALTER TABLE operator_questions ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename='operator_questions' AND policyname='tenant_isolation') THEN
    CREATE POLICY tenant_isolation ON operator_questions
      USING (tenant_id = current_setting('app.tenant_id', true))
      WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
  END IF;
END $$;

-- ============ 迁移: 专业化渗透报告 (2026-12-25 CWE/CVSS/修复建议) ============
-- worker 可显式写回缺陷分类/严重度评分/对症修复建议(执行面上下文更准);
-- 均为 LLM 输出, 消费侧(report_pro.go)格式/值域校验后采信, 缺失/非法时
-- 平台按漏洞类别保守推导并显式标注「估计」。cvss=0 表示未提供(非"零风险")。
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cwe         text    NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS cvss        double precision NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN IF NOT EXISTS remediation text    NOT NULL DEFAULT '';

-- ============ 迁移: Chat steering 操作员引导 (2026-12-25) ============
-- 操作员对运行中任务下达自然语言引导(借鉴 ARTEX chat steering)。
-- hint 是「建议」不是「授权」: 不改 scope、不绕审批/guard;
-- consumed_round=0 表示待消费, planner 每轮决策前注入并标记消费轮次,
-- worker claim 时同样下发。谁在何时说了什么全程留痕(activity+审计链)。
CREATE TABLE IF NOT EXISTS operator_hints (
  id             text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id      text NOT NULL DEFAULT 't-default',
  task_id        text NOT NULL,
  text           text NOT NULL,
  consumed_round int  NOT NULL DEFAULT 0,
  created_by     text NOT NULL DEFAULT '',
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS operator_hints_task_idx ON operator_hints(task_id, created_at DESC);
ALTER TABLE operator_hints ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename='operator_hints' AND policyname='tenant_isolation') THEN
    CREATE POLICY tenant_isolation ON operator_hints
      USING (tenant_id = current_setting('app.tenant_id', true))
      WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
  END IF;
END $$;

-- ============ 迁移: LLM Recording + cached_tokens (2026-12-25) ============
-- 全对话留痕(借鉴 ARTEX Recording): 「模型为什么这么判」可审。
-- 入库前截断+脱敏(provider key 与任务凭据不得明文落库)。
ALTER TABLE llm_usage ADD COLUMN IF NOT EXISTS cached_tokens int NOT NULL DEFAULT 0;
CREATE TABLE IF NOT EXISTS llm_messages (
  id            bigserial PRIMARY KEY,
  tenant_id     text NOT NULL DEFAULT 't-default',
  task_id       text NOT NULL DEFAULT '',
  role          text NOT NULL DEFAULT '',
  model         text NOT NULL DEFAULT '',
  system_prompt text NOT NULL DEFAULT '',
  messages      text NOT NULL DEFAULT '',   -- JSON 数组(截断+脱敏后)
  response      text NOT NULL DEFAULT '',
  prompt_tokens     int NOT NULL DEFAULT 0,
  completion_tokens int NOT NULL DEFAULT 0,
  cached_tokens     int NOT NULL DEFAULT 0,
  created_at    timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS llm_messages_task_idx ON llm_messages(task_id, created_at DESC);
ALTER TABLE llm_messages ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename='llm_messages' AND policyname='tenant_isolation') THEN
    CREATE POLICY tenant_isolation ON llm_messages
      USING (tenant_id = current_setting('app.tenant_id', true))
      WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
  END IF;
END $$;

-- ============ 迁移: SKILL.md 技能系统 (2026-12-25) ============
-- 可复用测试方法论(借鉴 ARTEX Skills): Markdown + front matter 触发词,
-- 按任务 objective 关键词匹配注入 planner situation。
-- 技能是「方法论建议」不是「授权」: 不改 scope、不绕审批/guard。
-- builtin 技能由平台内置(代码种子, 不可删), 用户技能可增删改。
CREATE TABLE IF NOT EXISTS skills (
  id          text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id   text NOT NULL DEFAULT 't-default',
  name        text NOT NULL,
  description text NOT NULL DEFAULT '',
  triggers    text NOT NULL DEFAULT '[]',  -- JSON 数组: objective 匹配关键词
  phases      text NOT NULL DEFAULT '[]',  -- JSON 数组: 适用阶段(recon/model/attack/verify)
  boundaries  text NOT NULL DEFAULT '',    -- 边界声明(注入时随附)
  body        text NOT NULL DEFAULT '',    -- Markdown 方法论正文
  builtin     boolean NOT NULL DEFAULT false,
  enabled     boolean NOT NULL DEFAULT true,
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS skills_enabled_idx ON skills(enabled, builtin);
ALTER TABLE skills ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename='skills' AND policyname='tenant_isolation') THEN
    CREATE POLICY tenant_isolation ON skills
      USING (tenant_id = current_setting('app.tenant_id', true))
      WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
  END IF;
END $$;

-- ============ 迁移: 证据存证 artifact (2026-12-25, #196 headless browser) ============
-- 沙箱容器 --rm 即焚: 截图等证据文件只留 workDir 路径等于没存。
-- runner 经内部 artifact API 上传, 控制面落盘 DataDir/artifacts/<task>/ 并登记元数据;
-- 前端经 JWT API 按任务隔离取图。内容魔数校验(只收真实 PNG), 2MB 上限。
CREATE TABLE IF NOT EXISTS task_artifacts (
  id           text PRIMARY KEY DEFAULT gen_random_uuid()::text,
  tenant_id    text NOT NULL DEFAULT 't-default',
  task_id      text NOT NULL,
  intent_id    text NOT NULL DEFAULT '',
  kind         text NOT NULL DEFAULT 'screenshot',
  name         text NOT NULL DEFAULT '',
  content_type text NOT NULL DEFAULT 'image/png',
  size         int NOT NULL DEFAULT 0,
  path         text NOT NULL,              -- DataDir 相对路径(不暴露绝对路径)
  meta         text NOT NULL DEFAULT '{}', -- JSON: 页面 URL 等溯源信息
  created_at   timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS task_artifacts_task_idx ON task_artifacts(task_id, created_at DESC);
ALTER TABLE task_artifacts ENABLE ROW LEVEL SECURITY;
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename='task_artifacts' AND policyname='tenant_isolation') THEN
    CREATE POLICY tenant_isolation ON task_artifacts
      USING (tenant_id = current_setting('app.tenant_id', true))
      WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
  END IF;
END $$;

-- ============ 迁移: 任务归档 (2026-12-25, #201 演示数据隔离) ============
-- 客户控制台第一屏不应混入 [e2e]/[eval] 测试任务。归档是软标记:
-- 列表默认过滤 archived_at IS NOT NULL; include_archived=1 显式审计口径。
-- 数据与审计链完整保留, 可取消归档; running/paused 不可归档(API 层 409)。
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS archived_at timestamptz;
CREATE INDEX IF NOT EXISTS tasks_archived_idx ON tasks(archived_at);
