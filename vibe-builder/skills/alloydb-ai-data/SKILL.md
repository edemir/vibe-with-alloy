---
name: alloydb-ai-data
description: "Design and write PostgreSQL 18 AI, hybrid search, natural-language analytics (AlloyDB Context Sets / QueryData), external-object multimodal state, forecasting, graph, and lakehouse SQL on Google Cloud AlloyDB. Use whenever an app searches by meaning, keywords, error codes, recency, or visual/video content; filters, matches, deduplicates, ranks, or sums exact numbers over unstructured text or media (ai.if, ai.rank, ai.generate, ScaNN, pg_textsearch BM25, rum, pg_trgm); answers plain-English business questions over structured data (QueryData Context Sets: templates, facets, value searches); tracks shared state, approvals, or remix lineage over GCS images/videos/docs (gcs_uri, multimodal embeddings, ltree, SKIP LOCKED); forecasts trends (TimesFM ai.forecast); traverses graphs (WITH RECURSIVE SEARCH/CYCLE, ltree); or joins live data with Iceberg / BigQuery. Don't use for simple CRUD, local SQLite, or non-AlloyDB databases (Firestore, Spanner, MongoDB, MySQL)."
---

# AlloyDB PostgreSQL 18 AI, Search, Semantic Context & Multimodal State

Collapse external vector stores, search clusters, ad-hoc NL2SQL middleware, and application-side LLM loops into single-roundtrip **AlloyDB PostgreSQL 18 SQL** — while applying strict **cardinality restraint, deterministic SQL funneling, semantic metric grounding, and storage-tier separation**.

Fetch bundled domain-neutral references via `get_skill_resources` as needed:
- `references/sql_recipes.sql` — Canonical PG 18 patterns (cardinality-gated vector/hybrid search, semantic joins, grounded aggregations, `TimesFM`, cycle-safe graphs + Iceberg, and external `gcs_uri` object state).
- `references/context_set_example.json` — Canonical `QueryData` Context Set structure (`templates`, structured + AI `facets`, and fuzzy/semantic `value_searches`).

---

## 1. Core Architectural Meta-Principles

1. **Right-Size to Data Physics (Restraint Over Cargo-Cult Indexing):**
   Choose access paths based on actual or expected table cardinality — never attach approximate nearest-neighbor (`ScaNN`/`HNSW`) or inverted (`BM25`/`RUM`) indexes to tiny lookup tables where an exact sequential scan is faster and 100% accurate, and only add `BM25` or `RUM` when query predicates actually require corpus IDF or index-ordered phrase/timestamp scans.
2. **3-Stage Hybrid Pipeline (*Deterministic Prune → Bounded AI → Exact SQL Math*):**
   Never ask an LLM to join unbounded tables, enforce tenant permissions, or compute arithmetic:
   - **Stage 1 (Deterministic Prune):** Apply PostgreSQL `ROW LEVEL SECURITY` + B-tree predicates + `ScaNN` / `BM25` / `RUM` / `pg_trgm` inside a CTE to bound candidates (`LIMIT <= 50`).
   - **Stage 2 (Batched Semantic Evaluation):** Run `ai.if(..., batch_size => 20)`, `ai.rank()`, or `ai.generate()` strictly over the bounded candidate set.
   - **Stage 3 (Exact SQL Aggregation):** Deduplicate entity keys (`SELECT DISTINCT entity_id`) and compute `SUM()`, `COUNT()`, `AVG()` in native SQL.
3. **Ground Dynamic Queries in a Semantic Layer (`QueryData` Context Sets):**
   Raw `information_schema` Text-to-SQL guesses join paths and invents conflicting metric formulas. Whenever users or agents ask open-ended or faceted natural-language questions, author a declarative **AlloyDB `QueryData` Context Set (`context_set.json`)** so business logic, hybrid filters, and entity resolution are governed centrally and executed under PostgreSQL RLS.
4. **Thin Relational State, External Binary Payloads (`> 64 KB` Split):**
   Keep database tuples small (`< 64 KB`: relational attributes, workflow state machines, idempotency keys, `ltree` lineage paths, embeddings, and `gcs_uri TEXT` pointers) and store heavy binary payloads (documents, images, video, audio, archives) in object storage.

---

## 2. Primitive Selection Matrix

| Computational Need | AlloyDB PG 18 Primitive | Operational Rationale |
| :--- | :--- | :--- |
| **Small-Table Semantic Lookup (`< 2,000` rows)** | Exact `vector` `<=>` scan (NO ANN/BM25 index) + B-tree | `< 2ms` sequential SIMD scan with **100% recall** and zero index maintenance overhead. |
| **Filtered Vector Search (`>= 2,000` rows)** | `alloydb_scann` (`<=>` cosine, `quantizer = 'sq8'`) | 4.5x smaller index RAM than HNSW; native relational predicate pushdown without post-filter recall collapse. |
| **Lexical Term Relevance (IDF)** | `pg_textsearch` (`<@>` BM25 score) | Corpus-wide IDF + length-normalized BM25 inside Postgres; fuse with `ScaNN` via Reciprocal Rank Fusion (RRF). |
| **Phrase + Attribute-Ordered Search** | `rum` (`<=>` timestamp/addon distance + `@@` tsquery) | Attaches ordering attributes (e.g., timestamps) inside the posting tree for zero-heap-sort top-K retrieval. |
| **Typo-Tolerant Entity Matching** | `pg_trgm` (`%`, `<->` GiST/GIN) | Fast trigram similarity to prune fuzzy string candidates or resolve messy user inputs before LLM calls. |
| **Governed NL2SQL / Conversational Analytics** | **AlloyDB Context Sets (`QueryData`)**: `templates` + `facets` + `value_searches` | Declarative JSON semantic layer (`agent_context_reference.context_set_id`); supersedes legacy `alloydb_ai_nl`. |
| **External Object State & Multimodal Search** | `gcs_uri TEXT` + `vector(1408)` (`multimodalembedding@001`) + `ltree` + `SKIP LOCKED` | Tracks two-phase object lifecycle, provenance trees, idempotent async jobs, and cross-modal similarity in `< 200 MB`. |
| **Zero-Shot Time-Series Forecasting** | `ai.forecast(model_id => 'timesfm-2.0', ...)` | Multi-series (`id_cols`) forecasting directly over relational history inside SQL (`UNLOGGED` scratch tables save WAL). |
| **Graphs & Hierarchical Trees** | PG 18 `WITH RECURSIVE ... SEARCH / CYCLE`, `ltree`, `pgRouting` | Cycle-safe traversal via covering B-trees (`INCLUDE`) + `400 MB` Columnar Engine (`Apache AGE` / `GRAPH_TABLE` unavailable). |
| **Hot Operational + Cold Parquet Joins** | `USING iceberg` (Streaming Scan) + `bigquery_fdw` | Zero-BQ-slot-cost scan on partition-pruned Parquet (`150–350ms`); use `bigquery_fdw` for unindexed multi-TB scans. |

---

## 3. Mandatory Engineering Guardrails

1. **Cardinality Gate (`ScaNN` & `BM25`):**
   - **`< 2,000` rows:** **Forbid `USING scann`, `USING hnsw`, and `USING bm25`.** Use exact `<=>` ordering + B-tree indexes.
   - **`2,000 – 10,000` rows:** For actively growing tables, set `scann.enable_index_maintenance = on` and `scann.enable_index_with_insufficient_data = on` *(keep `scann.allow_blocked_operations = off`!)* with `WITH (mode = 'AUTO', quantizer = 'sq8')`. For bounded static tables, use `WITH (num_leaves = 64, quantizer = 'sq8')`.
   - **`> 10,000` rows:** Use `USING scann ... WITH (mode = 'AUTO', quantizer = 'sq8')` plus `USING bm25` / `USING rum` as required by query predicates.
2. **`pg_textsearch` BM25 Sign Convention:** `<@>` returns **negative** scores (more negative = better match). Always write `WHERE (col <@> $q) < 0 ORDER BY col <@> $q ASC LIMIT K` (never `DESC`).
3. **Context Set Structure (`QueryData`):** Never install `alloydb_ai_nl`. Author `context_set.json` with:
   - `"templates"`: Parameterized (`$1`, `$2`) golden SQL locking in canonical joins, `LIMIT` funnels, `batch_size => 20`, and exact `SUM()/COUNT()`.
   - `"facets"`: Modular predicates combining relational filters and `ai.if(..., batch_size => 20)` / `<=>` conditions.
   - `"value_searches"`: `pg_trgm` or vector queries mapping informal user phrases/aliases to canonical stored column values.
   - Execute all `QueryData` SQL inside an RLS-scoped transaction (`SELECT set_config('app.iap_user_email', $1, true)`).
4. **External Object Hygiene & Idempotency:** Forbid `BYTEA` or base64 columns for binary files (`> 64 KB`). Enforce a natural idempotency constraint (e.g., `UNIQUE (scope_id, params_sha256)`), claim async work with `FOR UPDATE SKIP LOCKED`, and filter reads with `WHERE status = 'READY'`.
5. **Embedding Model Selection & Dimensionality (Never Mismatch Column & Model):**
   Match the `vector(N)` column and cast to the model's actual output dimension — a mismatch raises a runtime PostgreSQL error (`expected N dimensions, not M`) and breaks semantic search:
   - **Fast interactive search default (English/code):** `text-embedding-005` → **`vector(768)`** (fastest pre-registered model, 4× smaller vectors/scans, supports batching).
   - **Fast multilingual (768d):** `text-multilingual-embedding-002` → **`vector(768)`**.
   - **Maximum semantic recall / complex retrieval:** `gemini-embedding-001` → **`vector(3072)`** (slower remote inference, 4× storage, single input per request; only use `vector(768)` if you explicitly pass `output_dimensionality = 768` via SDK/custom endpoint).
   - **Multimodal:** `multimodalembedding@001` → **`vector(1408)`**.
   - Never silently swallow embedding or vector-query exceptions into a keyword-only fallback without logging the error loudly.
6. **Low-Latency Search Structure (SQL + UI Affordances):**
   - **Compute the query vector once:** Always wrap `google_ml.embedding(...)` in `WITH q AS MATERIALIZED (...)` — never inline `embedding(...)` inside `ORDER BY` or `WHERE`, where PostgreSQL can re-call Vertex AI per row.
   - **Keep the search hot path LLM-free:** Pre-compute row embeddings on write (or async background). Never run `ai.if()` / `ai.rank()` on every keystroke; reserve LLM reranking for explicit "AI filter / Deep search" triggers over bounded `LIMIT <= 25` candidates.
   - **Cache query vectors:** Keep a small in-memory LRU cache (e.g., 100 normalized query strings) in the app server so repeated or backspaced searches skip the remote embedding round-trip (`< 15ms`).
   - **UI debouncing & cancellation:** Debounce semantic search requests (`250–350ms`), cancel stale requests with `AbortController`, and guard against out-of-order responses.
   - **Progressive UX & match badges:** Filter already-loaded rows by substring/keyword immediately on keystroke, show a subtle `"Searching by meaning…"` indicator while the debounced semantic query runs, and label semantic hits (e.g. a quiet `"Related"` badge) using a SQL `match_type` (`'exact'` vs `'semantic'`) column — or offer an explicit `Exact | Smart` toggle when users frequently scan by exact text.
7. **Express Columnar Cap (`400 MB`):** Never call `google_columnar_engine_add()` on `USING iceberg` tables in AlloyDB Express; rely on partition pruning (`WHERE dt_day >= CURRENT_DATE - 7`) and reserve columnar caching for hot local tables.

---

## 4. Composing With Cloud Run & AlloyDB Express Provisioning
* If the project **already connects** to an AlloyDB instance, apply these schemas, queries, and Context Sets directly.
* While building locally, prototype schemas and queries against PGlite (same PostgreSQL dialect); AlloyDB-only functions (`ai.*`, ScaNN, `QueryData`) run after publishing.
* If the user asks to **deploy, publish, or share the app with their team**, call `lookup_skill` for **`vibe-publish`** (the org's `vibe-publisher` service provisions AlloyDB Express, GCS state, and Cloud Run server-side).
