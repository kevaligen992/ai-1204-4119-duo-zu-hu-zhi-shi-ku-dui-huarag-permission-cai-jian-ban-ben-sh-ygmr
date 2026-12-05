# tenant_rag_acl_guard 系统规格与契约规范（SPEC）

## 1. 架构分层与依赖方向

本项目采用严格无环有向图（DAG）模块切分，所有跨模块调用均通过目标模块的公开门面（`__init__.py`、`contracts.py`、`service.py`），禁止跨模块访问内部算法实现文件：

```text
core (rag_acl_db)
 ├── doc_clause_chunker (M1)
 ├── coref_query_rewriter (M2)
 ├── tenant_acl_prefilter (M3)
 ├── doc_version_evictor (M4) ──> M1, M3
 ├── hybrid_bm25_vec_search (M5) ──> M3, M4
 ├── cross_evidence_rerank (M6) ──> M5 (contracts)
 ├── entity_memory_guard (M8) ──> M2, M3, M4
 └── grounded_reply_ledger (M7) ──> M2, M3, M4, M5, M6, M8
```

## 2. SQLite WAL 数据字典

所有持久化状态存放在单一 SQLite 数据库（强制 `PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`）：

| 表名 | 主键 | 核心字段 | 约束说明 |
| --- | --- | --- | --- |
| `doc_revisions` | `(tenant_id, doc_id, revision_id)` | `title`, `classification`, `status`, `effective_from`, `effective_until`, `lock_version`, `content_sha256`, `raw_text` | 同租户同文档的 `ACTIVE` 版本半开时间窗 `[effective_from, effective_until)` 不允许重叠；撤销/更新按 `lock_version` 做乐观锁校验 |
| `doc_chunks` | `chunk_id` | `tenant_id`, `doc_id`, `revision_id`, `section_path`, `clause_number`, `char_start`, `char_end`, `raw_excerpt`, `normalized_text`, `excerpt_sha256` | 外键级联关联 `doc_revisions`；强制满足 `raw_text[char_start:char_end] == raw_excerpt` |
| `acl_rules` | `rule_id` | `tenant_id`, `doc_id`, `chunk_id`, `subject_type`, `subject_value`, `effect`, `priority` | `effect ∈ {ALLOW, DENY}`；任何命中的 `DENY` 规则无条件覆盖所有 `ALLOW` 规则 |
| `acl_epochs` | `tenant_id` | `acl_version`, `epoch_hash`, `updated_at` | 每次 ACL 规则变更单调递增 `acl_version` 并重算 `epoch_hash` |
| `dialog_turns` | `turn_id` | `tenant_id`, `session_id`, `user_id`, `turn_index`, `user_query`, `rewritten_query`, `resolved_entities_json`, `memory_persisted` | 会话历史严格绑定 `(tenant_id, session_id)` 且首问绑定提问账号 `user_id`，杜绝跨租户/跨账号实体泄漏；原始轮次只追加不改写，是取证原始记录 |
| `session_bindings` | `(tenant_id, session_id)` | `user_id`, `principal_json`, `first_seen_at`, `last_seen_at`, `turn_count` | 会话与首个提问账号严绑；其他 `user_id` 复用同一会话抛 `SESSION_ACCOUNT_BINDING_MISMATCH`（403）并写 `SESSION_BINDING_VIOLATION` 审计 |
| `entity_dispositions` | `disposition_id`（按 `tenant\|session\|entity_key` 确定性 uuid5） | `entity_text`（取证明文）, `entity_key`, `mask_token`, `source_doc_ids_json`, `classification`, `trigger_type`, `disposition`, `reason_code`, `reason_detail`, `acl_epoch_hash`, `corpus_state_hash`, `entity_sha256` | 每个会话实体的系统裁定记录：`RETAIN_VISIBLE` / `DYNAMIC_MASK` / `SCRUB_ACTIVE_PROJECTION`，必带理由码与理由文本；同实体重复裁定按主键 upsert 最新状态，裁定事件另写 `acl_audit_events.ENTITY_MEMORY_ADJUDICATED` |
| `idempotency_records` | `idempotency_key` | `tenant_id`, `session_id`, `user_id`, `request_hash`, `ledger_id`, `response_json`, `created_at` | 重试幂等：同键且 `request_hash` 相同回放首次回执；同键不同载荷抛 `IDEMPOTENCY_KEY_CONFLICT`（409） |
| `retrieval_cache` | `cache_key` | `tenant_id`, `principal_hash`, `query_hash`, `corpus_state_hash`, `payload_json` | 命中键包含 `corpus_state_hash = H(active_revisions + acl_epoch_hash)`；文档/权限变更同步清空该租户缓存 |
| `reply_ledger` | `ledger_id` | `tenant_id`, `session_id`, `user_id`, `rewritten_query`, `corpus_state_hash`, `acl_epoch_hash`, `refused`, `refusal_reason`, `confidence`, `citations_json`, `prev_hash`, `entry_hash` | 同租户记录按 `prev_hash -> entry_hash` 构成 SHA-256 哈希链，可检测库内篡改；被实体门禁拒答的探针仍落台账（`refused=1, refusal_reason=ENTITY_ACCESS_REVOKED`），但不写 `dialog_turns` |
| `acl_audit_events` | `event_id` | `tenant_id`, `event_type`, `target_doc_id`, `target_revision_id`, `actor_id`, `detail_json` | 记录版本写入、版本撤销、ACL 变更、实体裁定、实体门禁阻断、会话绑定冲突全量审计事件 |

## 3. 核心状态变更传播协议

当发生文档撤销或 ACL 收紧时，状态变化按以下链路即时传播至下游模块：

1. **文档版本撤销（`POST /api/docs/revoke`）**：
   - `doc_version_evictor` 校验 `expected_lock_version` 并原子更新状态为 `REVOKED`，递增 `lock_version`，清理 `retrieval_cache` 并写入 `acl_audit_events`。
   - `hybrid_bm25_vec_search` 在下一次检索时获得新 `corpus_state_hash`（强制缓存未命中），从候选池彻底移除该版本切片。
   - `cross_evidence_rerank` 在无剩余授权依据时触发 `NO_AUTHORIZED_EVIDENCE` 拒答。
   - `grounded_reply_ledger` 记录拒答原因与新状态摘要到防篡改台账。
2. **行级 ACL 收紧（`POST /api/acl/update` 写入 `DENY`）**：
   - `tenant_acl_prefilter` 写入规则、递增 `acl_version`、重算 `acl_epoch_hash`、清空该租户 `retrieval_cache` 并记审计事件。
   - `doc_version_evictor.get_active_snapshot` 生成新 `corpus_state_hash`。
   - `hybrid_bm25_vec_search` 前置裁剪阶段按 `EXPLICIT_DENY_OVERRIDE` 排除受限文档，不将其计入 BM25 IDF 与向量候选。
   - `cross_evidence_rerank` 与 `grounded_reply_ledger` 输出拒答回执与 `blocked_doc_reasons` 诊断字段。
3. **会话中途撤权/撤稿的实体记忆裁定（M8 `entity_memory_guard`）**：
   - **触发时机**：`POST /api/acl/update`、`POST /api/docs/revoke` 经 M7 包装器在状态变更提交后调用 `adjudicate_tenant_sessions` 即时裁定全部绑定会话；每次 `POST /api/ask` 入口再按当前账号最新状态做权威裁定（懒裁定兜底，直接调用 M3/M4 底层变更也不影响入口安全）。
   - **裁定规则**：对会话历史（含当前追问）提取的每个实体，用标题/原文 LIKE 定位受管来源修订，再以最新 `acl_epoch_hash`、有效版本窗与账号密级做访问评估：仍有可访问来源 → `RETAIN_VISIBLE`（`ENTITY_STILL_AUTHORIZED`）；命中匹配账号的显式 DENY → `DYNAMIC_MASK`（`EXPLICIT_DENY_RULE_MATCHES_ACCOUNT` / `ACL_PERMISSION_REVOKED`）；来源修订 `REVOKED/SUPERSEDED/过期` → `DYNAMIC_MASK`（`SOURCE_REVISION_REVOKED_OR_EVICTED` / `DOCUMENT_WITHDRAWN`）；密级不足 → 等价撤权；无来源映射 → `RETAIN_VISIBLE` 由下游前置裁剪兜底。`entity_memory.strategy=SCRUB_ACTIVE_PROJECTION` 时高风险实体改判 `SCRUB_ACTIVE_PROJECTION`（从派生活动实体状态剔除）。
   - **处置取舍（系统裁定并写明理由）**：不采用「撤权瞬间物理清洗 `dialog_turns`」（破坏取证原始记录）；也不采用无校验的裸动态遮蔽（漏遮即侧信道）。默认 `HYBRID_IMMUTABLE_MASK`：原始对话、台账与 `entity_dispositions` 取证明文只追加；M2 指代消解只消费掩码投影（受保护实体替换为稳定令牌 `[REDACTED_ENTITY_<sha256(key)[:10]>]`，同实体跨轮令牌一致以维持指代链）；改写结果与回执字段经 `scan_entity_leaks` 全量残留扫描，发现任一原始实体残留即抛 `ENTITY_MASK_LEAK_DETECTED`（403，fail-closed）。裁定理由全文（含两种方案取舍）写入 `reason_detail` 与审计事件。
   - **入口门禁**：追问经掩码投影消解后，若当前问句直接包含受保护实体，或消解先验锚定到受保护令牌（代词/省略追问），门禁判 `blocked=true`，输出 `refused=true, refusal_reason=ENTITY_ACCESS_REVOKED` 的 200 回执（消息体不含原始实体名），不调用检索、不写 `dialog_turns`（`memory_persisted=false`），但写哈希链台账与 `ENTITY_MEMORY_BLOCKED` 审计。客户端显式 `"probe": true` 的请求同样不进入实体记忆。
   - **账号严绑**：`(tenant_id, session_id)` 首问写入 `session_bindings.user_id` 与最近 principal 快照；后续请求账号不一致即在独立事务写 `SESSION_BINDING_VIOLATION` 审计后抛 `SESSION_ACCOUNT_BINDING_MISMATCH`（HTTP 403），实体记忆读接口同样强制校验。
   - **幂等**：`/api/ask` 接受 `idempotency_key`（或 `Idempotency-Key` 头）/`request_id`；请求哈希覆盖 tenant/session/user/query/as_of/top_k/use_cache/probe/persist_memory；命中同键同哈希直接回放已存回执（`idempotent_replay=true`，同一 `ledger_id`，不新增轮次/台账/审计）；同键异载荷 → 409 `IDEMPOTENCY_KEY_CONFLICT`。

## 4. REST API 契约与错误码

- `200 OK`：业务成功（拒答场景仍返回 `200`，并在回执体中明确标注 `"refused": true` 与 `"refusal_reason"`；实体门禁拒答码为 `ENTITY_ACCESS_REVOKED`）。
- `400 Bad Request`：`INVALID_PAYLOAD` / `INVALID_JSON` / `INVALID_VALUE`。
- `403 Forbidden`：`ACL_VIOLATION`（二次校验拦截越权或篡改切片）、`SESSION_ACCOUNT_BINDING_MISMATCH`（会话提问账号不一致，防越权窃听）、`ENTITY_MASK_LEAK_DETECTED`（遮蔽漏遮的 fail-closed 拦截）。
- `404 Not Found`：`NOT_FOUND`。
- `409 Conflict`：`REVISION_WINDOW_OVERLAP`、`OPTIMISTIC_LOCK_CONFLICT`、`STORAGE_CONSTRAINT`、`IDEMPOTENCY_KEY_CONFLICT`。
