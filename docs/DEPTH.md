# tenant_rag_acl_guard 模块架构与深度陷阱登记（DEPTH）

- 项目名称：`tenant_rag_acl_guard`
- 领域：AI/ML - 搜索与推荐
- 运行形态：纯后端（CLI + Python 3.11 标准库 HTTP API，零第三方依赖）
- 核心业务对象：多租户对话提问与知识文档 ACL / 修订版本
- 核心业务产物：经权限前置过滤与过期版本剔除的可溯源证据回复单

## 功能模块

| 模块编号 | 模块名称 | 职责边界 | 核心文件 | 独立测试 |
| --- | --- | --- | --- | --- |
| M1 | 文档条款切分器（`doc_clause_chunker`） | 按章节与条款层级切分原文，维护精确 Unicode 字符偏移与 SQLite 切片持久化 | `src/tenant_rag_acl_guard/doc_clause_chunker/__init__.py` `src/tenant_rag_acl_guard/doc_clause_chunker/contracts.py` `src/tenant_rag_acl_guard/doc_clause_chunker/unicode_clause_splitter.py` `src/tenant_rag_acl_guard/doc_clause_chunker/service.py` | `tests/test_doc_clause_chunker.py` |
| M2 | 多轮指代改写器（`coref_query_rewriter`） | 按租户会话隔离提取实体状态，消解中英文代词与短追问省略 | `src/tenant_rag_acl_guard/coref_query_rewriter/__init__.py` `src/tenant_rag_acl_guard/coref_query_rewriter/contracts.py` `src/tenant_rag_acl_guard/coref_query_rewriter/coref_resolver.py` `src/tenant_rag_acl_guard/coref_query_rewriter/service.py` | `tests/test_coref_query_rewriter.py` |
| M3 | 租户行级权限前置裁剪器（`tenant_acl_prefilter`） | 强租户隔离、密级校验、行/切片级 DENY 覆盖 ALLOW 仲裁与 ACL 纪元哈希 | `src/tenant_rag_acl_guard/tenant_acl_prefilter/__init__.py` `src/tenant_rag_acl_guard/tenant_acl_prefilter/contracts.py` `src/tenant_rag_acl_guard/tenant_acl_prefilter/acl_policy_engine.py` `src/tenant_rag_acl_guard/tenant_acl_prefilter/service.py` | `tests/test_tenant_acl_prefilter.py` |
| M4 | 文档修订失效与版本注册表（`doc_version_evictor`） | 生效时间窗重叠拦截、乐观锁版本撤销、按查询时刻剔除过期版本及缓存摘要失效 | `src/tenant_rag_acl_guard/doc_version_evictor/__init__.py` `src/tenant_rag_acl_guard/doc_version_evictor/contracts.py` `src/tenant_rag_acl_guard/doc_version_evictor/revision_registry.py` `src/tenant_rag_acl_guard/doc_version_evictor/service.py` | `tests/test_doc_version_evictor.py` |
| M5 | 权限前置混合检索器（`hybrid_bm25_vec_search`） | 仅在授权且有效切片池内执行 BM25 + 特征哈希余弦检索、异构分数校准、RRF 融合与状态哈希缓存 | `src/tenant_rag_acl_guard/hybrid_bm25_vec_search/__init__.py` `src/tenant_rag_acl_guard/hybrid_bm25_vec_search/contracts.py` `src/tenant_rag_acl_guard/hybrid_bm25_vec_search/hybrid_fusion_ranker.py` `src/tenant_rag_acl_guard/hybrid_bm25_vec_search/service.py` | `tests/test_hybrid_bm25_vec_search.py` |
| M6 | 跨证据精排与校准拒答门禁（`cross_evidence_rerank`） | 计算实体覆盖率、标题对齐与词距紧密度，以温度缩放校准概率与 OOD 拒答门禁防止编造 | `src/tenant_rag_acl_guard/cross_evidence_rerank/__init__.py` `src/tenant_rag_acl_guard/cross_evidence_rerank/contracts.py` `src/tenant_rag_acl_guard/cross_evidence_rerank/calibrated_reranker.py` `src/tenant_rag_acl_guard/cross_evidence_rerank/service.py` | `tests/test_cross_evidence_rerank.py` |
| M7 | 可溯源回复台账与编排器（`grounded_reply_ledger`） | 编排 M1..M6 全链路、引用防泄漏二次校验、SHA-256 哈希链审计台账与原子化清单导出 | `src/tenant_rag_acl_guard/grounded_reply_ledger/__init__.py` `src/tenant_rag_acl_guard/grounded_reply_ledger/contracts.py` `src/tenant_rag_acl_guard/grounded_reply_ledger/ledger_composer.py` `src/tenant_rag_acl_guard/grounded_reply_ledger/service.py` | `tests/test_grounded_reply_ledger.py` |

## 深度陷阱登记（TRAP）

| TRAP 编号 | 工程与算法风险 | 应对机制 | 处理位置 | 验证测试 |
| --- | --- | --- | --- | --- |
| TRAP-19 | 行级权限规则冲突时按优先级或写入顺序误放行被显式拒绝的用户 | 在强租户隔离与密级校验后，对全部命中规则执行显式 `DENY` 绝对优先于 `ALLOW` 的仲裁逻辑 | `src/tenant_rag_acl_guard/tenant_acl_prefilter/acl_policy_engine.py:56` | `tests/test_tenant_acl_prefilter.py::TestTenantAclPrefilter::test_explicit_deny_overrides_higher_priority_allow_trap19` |
| TRAP-25 | 同文档并发有效修订版本时间窗交叉导致新旧条款同时进入召回 | 使用半开区间 `[effective_from, effective_until)` 冲突检测，默认拒绝重叠写入，仅在 `supersede_active=True` 时原子替代旧版 | `src/tenant_rag_acl_guard/doc_version_evictor/revision_registry.py:32` | `tests/test_doc_version_evictor.py::TestDocVersionEvictor::test_overlapping_effective_window_rejected_trap25` |
| TRAP-26 | 多管理端并发撤销/修改文档版本引发后写覆盖（Lost Update） | 撤销语句强制带 `WHERE ... AND lock_version = ?` 乐观锁更新，过期版本写入抛出 `OptimisticLockConflictError`（HTTP 409） | `src/tenant_rag_acl_guard/doc_version_evictor/service.py:208` | `tests/test_doc_version_evictor.py::TestDocVersionEvictor::test_optimistic_lock_prevents_stale_revocation_trap26` |
| TRAP-44 | 越域（OOD）或无授权证据提问时强行返回高置信度幻觉答案 | 采用温度缩放校准概率与实体覆盖率双门禁，不足阈值时输出显式拒答码（`NO_AUTHORIZED_EVIDENCE` / `ENTITY_GROUNDING_MISS` / `LOW_CALIBRATED_CONFIDENCE`） | `src/tenant_rag_acl_guard/cross_evidence_rerank/calibrated_reranker.py:153` | `tests/test_cross_evidence_rerank.py::TestCrossEvidenceRerank::test_ood_ungrounded_query_refused_by_calibrated_gate_trap44` |
| TRAP-45 | NFKC 归一化、全角字符、零宽字符、Emoji 或 CRLF 清洗导致条款字符偏移漂移 | 直接在原始 Unicode 码点坐标系上计算 `[char_start, char_end)`，仅对检索索引副本归一化并逐条校验 `raw_text[start:end] == raw_excerpt` | `src/tenant_rag_acl_guard/doc_clause_chunker/unicode_clause_splitter.py:29` | `tests/test_doc_clause_chunker.py::TestDocClauseChunker::test_unicode_emoji_fullwidth_crlf_exact_offsets_trap45` |
| TRAP-50 | 无界 BM25 分数与有界余弦相似度直接线性相加导致尺度失衡 | 对 BM25 与余弦分别进行 z-score Logistic `[0, 1]` 异构尺度校准，并与加权倒数排名融合（RRF）联合排序 | `src/tenant_rag_acl_guard/hybrid_bm25_vec_search/hybrid_fusion_ranker.py:143` | `tests/test_hybrid_bm25_vec_search.py::TestHybridBm25VecSearch::test_heterogeneous_bm25_vec_calibration_and_rrf_trap50` |
| TRAP-54 | ACL 收紧或文档版本撤销后，旧检索缓存仍返回已被禁用的条款 | 以 `corpus_state_hash = SHA256(tenant + active_revisions + acl_epoch_hash)` 作为缓存主键并在变更事务中清除租户缓存 | `src/tenant_rag_acl_guard/doc_version_evictor/revision_registry.py:98` `src/tenant_rag_acl_guard/hybrid_bm25_vec_search/service.py:54` | `tests/test_doc_version_evictor.py::TestDocVersionEvictor::test_corpus_state_hash_changes_on_acl_and_revision_mutations_trap54` `tests/test_hybrid_bm25_vec_search.py::TestHybridBm25VecSearch::test_cache_hit_and_invalidation_on_acl_or_revision_change_trap54` |
