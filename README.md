> 本地环境准备见 [RUNNING.md](RUNNING.md)。当前执行环境不提供 Docker，不要先尝试 `docker compose`。

# tenant_rag_acl_guard

企业多租户知识库对话 RAG 检索、文档行级权限前置裁剪与版本失效引擎（纯 Python 3.11 标准库，零第三方依赖）。

## 核心能力

- **核心业务对象**：多租户对话提问与知识文档 ACL / 修订版本，以及会话级实体记忆处置裁定。
- **核心业务产物**：经权限前置过滤与过期版本剔除的可溯源证据回复单（含条款原文偏移、摘要校验与哈希链审计台账），以及会话中途撤权/撤稿时的实体处置裁定与遮蔽投影回执。
- **八个物理独立业务模块（无环 DAG）**：
  1. `doc_clause_chunker`：按章节/条款结构切分文档，并保持原文 Unicode 字符偏移 `[char_start, char_end)` 精确可回溯。
  2. `coref_query_rewriter`：按租户会话隔离的多轮指代消解与省略补全，将代词与短追问改写为自包含检索问句。
  3. `tenant_acl_prefilter`：SQLite WAL 租户与行/切片级 ACL 前置过滤，执行显式 DENY 优先于 ALLOW 仲裁并维护租户 ACL 纪元哈希。
  4. `doc_version_evictor`：文档修订版本与生效时间窗管理、半开区间重叠拦截、乐观锁防并发覆盖及 ACL+版本复合缓存失效。
  5. `hybrid_bm25_vec_search`：严格在 ACL 裁剪与过期版本剔除后运行的 BM25 + 特征哈希稠密余弦混合检索，使用异构分数校准与 RRF 融合。
  6. `cross_evidence_rerank`：跨证据相关性精排与温度缩放校准拒答门禁，对无授权依据或越域问题主动拒答。
  7. `grounded_reply_ledger`：端到端编排、带防泄漏二次校验的可溯源引用拼装、哈希链防篡改台账与原子化 JSON 审计清单导出。
  8. `entity_memory_guard`：会话严绑提问账号；会话中途撤权/撤稿时由系统对每个历史实体裁定处置（`DYNAMIC_MASK` / `SCRUB_ACTIVE_PROJECTION` / `RETAIN_VISIBLE`）并写明理由；保留不可变原始对话与台账供取证，改写/检索入口只消费按最新权限生成且通过全量漏遮扫描的遮蔽投影（漏遮即 fail-closed）；拒答探针不入对话记忆，`idempotency_key` 重试幂等。

## 快速运行

### 1. 运行测试套件

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p "test_*.py" -v
```

### 2. 运行内置演示与退化对抗场景（CLI）

```bash
PYTHONPATH=src python3 -m tenant_rag_acl_guard.cli demo
PYTHONPATH=src python3 -m tenant_rag_acl_guard.cli degraded
# 会话中途撤权/撤稿的实体记忆裁定全链路（16 项安全断言，all_checks_passed=true）
PYTHONPATH=src python3 -m tenant_rag_acl_guard.cli entity-memory
```

### 3. 启动纯标准库 HTTP API 服务

```bash
PYTHONPATH=src python3 -m tenant_rag_acl_guard.api --host 127.0.0.1 --port 8000
```

或通过容器编排启动（默认映射主机端口 `18219` -> 容器 `8000`）：

```bash
docker compose up --build
```

## API 路由概览

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/healthz` | 服务存活检查与 SQLite WAL 状态 |
| GET | `/routes` | 列出所有可用 HTTP 接口 |
| POST | `/api/docs/ingest` | 写入文档修订版本、切分条款并校验偏移 |
| POST | `/api/docs/revoke` | 带乐观锁版本号撤销指定文档版本、失效缓存并裁定会话实体记忆 |
| POST | `/api/acl/update` | 批量写入/更新行级或切片级 ACL 规则并推进 ACL 纪元，随后裁定全部绑定会话的实体处置 |
| POST | `/api/ask` | 会话账号绑定、实体记忆裁定与遮蔽改写、多轮指代消解、权限前置过滤、混合检索、校准拒答与台账落库；支持 `idempotency_key` / `Idempotency-Key` 重试与 `probe` 探针标记 |
| GET | `/api/ledger` | 按 `tenant_id` 查询可溯源回复台账、哈希链校验结果与权限审计事件 |
| POST | `/api/entity-memory/adjudicate` | 按最新权限裁定单会话或租户全部绑定会话的实体处置，返回理由码与遮蔽校验结果（公开视图不含原始敏感实体） |
| GET | `/api/entity-memory/session` | 按 `tenant_id&session_id&user_id` 查询账号绑定、实体处置记录与遮蔽后的历史投影；非绑定账号返回 403 |

## 会话中途撤权/撤稿的实体记忆裁定（M8）

典型时序（`sample_data/entity_memory_revocation.json` 可由 `cli entity-memory` 一键复现）：

1. 员工 `u_emp_orion` 在会话 `sess-em-orion-revoke` 中合法问及机密项目 `Project-Orion`（`FIN-MNA-900`，confidential，用户级 ALLOW），回复含可溯源条款。
2. 追问（代词「那它的预算和交割条件呢？」）之前，安全管理员写入该用户对 `FIN-MNA-900` 的显式 `DENY`（撤权）；或合规侧撤销该文档修订（撤稿）。
3. `entity_memory_guard` 对会话实体逐一取证来源文档并按**最新** ACL 纪元/有效版本窗裁定：
   - 仍可访问 → `RETAIN_VISIBLE`；
   - 撤权命中显式 DENY → `DYNAMIC_MASK` + `EXPLICIT_DENY_RULE_MATCHES_ACCOUNT` / `ACL_PERMISSION_REVOKED`；
   - 来源修订撤销/过期 → `DYNAMIC_MASK` + `SOURCE_REVISION_REVOKED_OR_EVICTED` / `DOCUMENT_WITHDRAWN`；
   - 严格策略下可裁定 `SCRUB_ACTIVE_PROJECTION`（仅清除派生投影，不动原始记录）。
4. 系统选择的默认裁定是**混合方案**：`dialog_turns` / `reply_ledger` / `entity_dispositions` 只追加不改写（取证完整），指代改写与检索入口只消费稳定掩码令牌（如 `[REDACTED_ENTITY_61377AEE54]`）的投影；输出前对 `rewritten_query`、`extracted_entities`、`resolved_antecedent` 等字段做残留实体扫描，任一漏遮即抛 `ENTITY_MASK_LEAK_DETECTED`（403，fail-closed）。
5. 锚定被撤实体的追问/探针在入口即获 `ENTITY_ACCESS_REVOKED` 拒答回执：回执与 HTTP 响应不含原始项目名；该类拒答探针**不写入 `dialog_turns` 实体记忆**（但仍写哈希链台账与 `ENTITY_MEMORY_BLOCKED` 审计事件）。
6. 会话主键 `(tenant_id, session_id)` 首问即绑定 `user_id`；其他账号复用同一会话返回 `403 SESSION_ACCOUNT_BINDING_MISMATCH` 并记 `SESSION_BINDING_VIOLATION` 审计，杜绝越权窃听。
7. 同一 `idempotency_key` + 相同请求哈希的重试直接回放首次回执（`idempotent_replay=true`、同一 `ledger_id`），不产生重复对话轮次/台账条目；同键不同载荷返回 `409 IDEMPOTENCY_KEY_CONFLICT`。

## 文档索引

- 接口与存储契约：[docs/SPEC.md](docs/SPEC.md)
- 模块边界与深度陷阱登记：[docs/DEPTH.md](docs/DEPTH.md)
