> 本地环境准备见 [RUNNING.md](RUNNING.md)。当前执行环境不提供 Docker，不要先尝试 `docker compose`。

# tenant_rag_acl_guard

企业多租户知识库对话 RAG 检索、文档行级权限前置裁剪与版本失效引擎（纯 Python 3.11 标准库，零第三方依赖）。

## 核心能力

- **核心业务对象**：多租户对话提问与知识文档 ACL / 修订版本。
- **核心业务产物**：经权限前置过滤与过期版本剔除的可溯源证据回复单（含条款原文偏移、摘要校验与哈希链审计台账）。
- **七个物理独立业务模块（无环 DAG）**：
  1. `doc_clause_chunker`：按章节/条款结构切分文档，并保持原文 Unicode 字符偏移 `[char_start, char_end)` 精确可回溯。
  2. `coref_query_rewriter`：按租户会话隔离的多轮指代消解与省略补全，将代词与短追问改写为自包含检索问句。
  3. `tenant_acl_prefilter`：SQLite WAL 租户与行/切片级 ACL 前置过滤，执行显式 DENY 优先于 ALLOW 仲裁并维护租户 ACL 纪元哈希。
  4. `doc_version_evictor`：文档修订版本与生效时间窗管理、半开区间重叠拦截、乐观锁防并发覆盖及 ACL+版本复合缓存失效。
  5. `hybrid_bm25_vec_search`：严格在 ACL 裁剪与过期版本剔除后运行的 BM25 + 特征哈希稠密余弦混合检索，使用异构分数校准与 RRF 融合。
  6. `cross_evidence_rerank`：跨证据相关性精排与温度缩放校准拒答门禁，对无授权依据或越域问题主动拒答。
  7. `grounded_reply_ledger`：端到端编排、带防泄漏二次校验的可溯源引用拼装、哈希链防篡改台账与原子化 JSON 审计清单导出。

## 快速运行

### 1. 运行测试套件

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -p "test_*.py" -v
```

### 2. 运行内置演示与退化对抗场景（CLI）

```bash
PYTHONPATH=src python3 -m tenant_rag_acl_guard.cli demo
PYTHONPATH=src python3 -m tenant_rag_acl_guard.cli degraded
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
| POST | `/api/docs/revoke` | 带乐观锁版本号撤销指定文档版本并失效缓存 |
| POST | `/api/acl/update` | 批量写入/更新行级或切片级 ACL 规则并推进 ACL 纪元 |
| POST | `/api/ask` | 执行多轮指代消解、权限前置过滤、混合检索、校准拒答与台账落库 |
| GET | `/api/ledger` | 按 `tenant_id` 查询可溯源回复台账、哈希链校验结果与权限审计事件 |

## 文档索引

- 接口与存储契约：[docs/SPEC.md](docs/SPEC.md)
- 模块边界与深度陷阱登记：[docs/DEPTH.md](docs/DEPTH.md)
