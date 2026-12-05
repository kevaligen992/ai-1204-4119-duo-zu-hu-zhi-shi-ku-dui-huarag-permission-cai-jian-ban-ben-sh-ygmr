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
 └── grounded_reply_ledger (M7) ──> M2, M3, M4, M5, M6
```

## 2. SQLite WAL 数据字典

所有持久化状态存放在单一 SQLite 数据库（强制 `PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`）：

| 表名 | 主键 | 核心字段 | 约束说明 |
| --- | --- | --- | --- |
| `doc_revisions` | `(tenant_id, doc_id, revision_id)` | `title`, `classification`, `status`, `effective_from`, `effective_until`, `lock_version`, `content_sha256`, `raw_text` | 同租户同文档的 `ACTIVE` 版本半开时间窗 `[effective_from, effective_until)` 不允许重叠；撤销/更新按 `lock_version` 做乐观锁校验 |
| `doc_chunks` | `chunk_id` | `tenant_id`, `doc_id`, `revision_id`, `section_path`, `clause_number`, `char_start`, `char_end`, `raw_excerpt`, `normalized_text`, `excerpt_sha256` | 外键级联关联 `doc_revisions`；强制满足 `raw_text[char_start:char_end] == raw_excerpt` |
| `acl_rules` | `rule_id` | `tenant_id`, `doc_id`, `chunk_id`, `subject_type`, `subject_value`, `effect`, `priority` | `effect ∈ {ALLOW, DENY}`；任何命中的 `DENY` 规则无条件覆盖所有 `ALLOW` 规则 |
| `acl_epochs` | `tenant_id` | `acl_version`, `epoch_hash`, `updated_at` | 每次 ACL 规则变更单调递增 `acl_version` 并重算 `epoch_hash` |
| `dialog_turns` | `turn_id` | `tenant_id`, `session_id`, `turn_index`, `user_query`, `rewritten_query`, `resolved_entities_json` | 会话历史严格绑定 `(tenant_id, session_id)`，杜绝跨租户实体泄漏 |
| `retrieval_cache` | `cache_key` | `tenant_id`, `principal_hash`, `query_hash`, `corpus_state_hash`, `payload_json` | 命中键包含 `corpus_state_hash = H(active_revisions + acl_epoch_hash)`；文档/权限变更同步清空该租户缓存 |
| `reply_ledger` | `ledger_id` | `tenant_id`, `session_id`, `user_id`, `rewritten_query`, `corpus_state_hash`, `acl_epoch_hash`, `refused`, `refusal_reason`, `confidence`, `citations_json`, `prev_hash`, `entry_hash` | 同租户记录按 `prev_hash -> entry_hash` 构成 SHA-256 哈希链，可检测库内篡改 |
| `acl_audit_events` | `event_id` | `tenant_id`, `event_type`, `target_doc_id`, `target_revision_id`, `actor_id`, `detail_json` | 记录版本写入、版本撤销、ACL 变更全量审计事件 |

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

## 4. REST API 契约与错误码

- `200 OK`：业务成功（拒答场景仍返回 `200`，并在回执体中明确标注 `"refused": true` 与 `"refusal_reason"`）。
- `400 Bad Request`：`INVALID_PAYLOAD` / `INVALID_JSON` / `INVALID_VALUE`。
- `403 Forbidden`：`ACL_VIOLATION`（二次校验拦截越权或篡改切片）。
- `404 Not Found`：`NOT_FOUND`。
- `409 Conflict`：`REVISION_WINDOW_OVERLAP`、`OPTIMISTIC_LOCK_CONFLICT`、`STORAGE_CONSTRAINT`。
