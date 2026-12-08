-- ============================================================================
-- AlloyDB PostgreSQL 18 Domain-Neutral Reference SQL Patterns (`alloydb-ai-data`)
--
-- Structural Patterns:
--   1A. Large-Corpus (`>= 2,000` rows) Filtered Vector Search + Batched AI Triage
--   1B. Small-Table (`< 2,000` rows) Exact Vector Scan (NO ANN/BM25 Index!)
--   1C. Fast Interactive App Search (Single MATERIALIZED Query Vector + Match Type)
--   2.  Hybrid ScaNN + BM25 (`pg_textsearch`) + RUM Timestamp Search (RRF) + Rank
--   3.  Batched Semantic Entity Resolution Join (`LATERAL` Prune + `ai.if`)
--   4.  Deterministic SQL Aggregation Gated by `ai.if()` (Zero Math Hallucination)
--   5.  In-SQL Multi-Series Forecasting (`ai.forecast` with `timesfm-2.0`)
--   6.  PG 18 Cycle-Safe Recursive Graph + Streaming Apache Iceberg Scan
--   7.  Thin Relational State + External GCS Object Pointers (`gcs_uri` + `ltree`
--       + `FOR UPDATE SKIP LOCKED` + `vector(1408)` Multimodal Search)
--
-- Embedding Model Dimensions:
--   `text-embedding-005`              -> vector(768)  (fast interactive default, English/code)
--   `text-multilingual-embedding-002` -> vector(768)  (fast multilingual)
--   `gemini-embedding-001`            -> vector(3072) (highest recall, slower inference & 4x size)
--   `multimodalembedding@001`         -> vector(1408) (text + image/video)
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS alloydb_scann;
CREATE EXTENSION IF NOT EXISTS pg_textsearch;
CREATE EXTENSION IF NOT EXISTS rum;
CREATE EXTENSION IF NOT EXISTS pg_trgm;
CREATE EXTENSION IF NOT EXISTS ltree;
CREATE EXTENSION IF NOT EXISTS google_ml_integration;


-- ============================================================================
-- PATTERN 1A: Large Corpus (`>= 2,000` rows) Filtered Vector Search + AI Triage
-- ============================================================================
CREATE TABLE IF NOT EXISTS reference_documents (
    doc_id        UUID PRIMARY KEY DEFAULT uuidv7(),
    category      TEXT NOT NULL,
    is_active     BOOLEAN NOT NULL DEFAULT TRUE,
    effective_dt  DATE NOT NULL,
    body_text     TEXT NOT NULL,
    embedding     vector(768) NOT NULL  -- `text-embedding-005` = 768d (use `vector(3072)` for `gemini-embedding-001`)
);

-- Quantized ScaNN index (4.5x smaller RAM than HNSW; for 2k-10k growing tables,
-- ensure `scann.enable_index_maintenance=on` & `scann.enable_index_with_insufficient_data=on`)
CREATE INDEX IF NOT EXISTS idx_ref_docs_scann
    ON reference_documents
    USING scann (embedding cosine)
    WITH (mode = 'AUTO', quantizer = 'sq8');

CREATE INDEX IF NOT EXISTS idx_ref_docs_filter
    ON reference_documents (category, is_active, effective_dt);

-- Stage 1 (Prune) -> Stage 2 (Batched AI Evaluation & Synthesis) ($1 = input_text, $2 = category):
WITH query_vec AS MATERIALIZED (
    SELECT google_ml.embedding('text-embedding-005', $1)::vector(768) AS vec
),
top_candidates AS (
    SELECT doc_id, body_text, effective_dt,
           (embedding <=> (SELECT vec FROM query_vec)) AS cosine_dist
      FROM reference_documents
     WHERE category = $2
       AND is_active = TRUE
       AND effective_dt >= $3::date
     ORDER BY embedding <=> (SELECT vec FROM query_vec)
     LIMIT 10
)
SELECT
    c.doc_id,
    c.body_text,
    ai.if(
        prompt => format('Does input [%s] conflict with reference policy [%s]?', $1, c.body_text),
        batch_size => 20
    ) AS conflict_detected,
    ai.generate(
        prompt => format('Synthesize a concise reconciliation between [%s] and [%s].', $1, c.body_text)
    ) AS suggested_resolution
  FROM top_candidates c;


-- ============================================================================
-- PATTERN 1B: Small Lookup Table (`< 2,000` rows) — Exact Sequential SIMD Scan
-- IMPORTANT: Omit `USING scann`, `USING hnsw`, and `USING bm25` below 2,000 rows!
-- ============================================================================
CREATE TABLE IF NOT EXISTS small_reference_items (
    item_id       UUID PRIMARY KEY DEFAULT uuidv7(),
    domain_scope  TEXT NOT NULL,
    is_approved   BOOLEAN NOT NULL DEFAULT TRUE,
    content_text  TEXT NOT NULL,
    embedding     vector(768) NOT NULL  -- `text-embedding-005` = 768d (use `vector(3072)` for `gemini-embedding-001`)
);

-- Standard B-tree ONLY (<2ms exact `<=>` scan with 100% recall on <2,000 rows):
CREATE INDEX IF NOT EXISTS idx_small_ref_scope
    ON small_reference_items (domain_scope, is_approved);

WITH query_vec AS MATERIALIZED (
    SELECT google_ml.embedding('text-embedding-005', $1)::vector(768) AS vec
)
SELECT item_id, content_text,
       1.0 - (embedding <=> (SELECT vec FROM query_vec)) AS exact_cosine_similarity
  FROM small_reference_items
 WHERE domain_scope = $2
   AND is_approved = TRUE
 ORDER BY embedding <=> (SELECT vec FROM query_vec)
 LIMIT 5;


-- ============================================================================
-- PATTERN 1C: Fast Interactive App Search (Single MATERIALIZED Embedding + UI Badge)
-- Pair with 250-350ms UI debounce + AbortController + server-side LRU query-vector cache.
-- No LLM rerank on the search hot path; returns `match_type` ('exact' | 'semantic') for UI badges.
-- ============================================================================
WITH q AS MATERIALIZED (
    SELECT google_ml.embedding('text-embedding-005', $1)::vector(768) AS vec
),
scored AS (
    SELECT item_id,
           content_text,
           (content_text ILIKE '%' || $1 || '%') AS is_exact,
           CASE
               WHEN embedding IS NOT NULL THEN 1.0 - (embedding <=> (SELECT vec FROM q))
               ELSE 0.0
           END AS semantic_sim
      FROM small_reference_items
     WHERE domain_scope = $2
       AND is_approved = TRUE
)
SELECT item_id,
       content_text,
       CASE WHEN is_exact THEN 'exact' ELSE 'semantic' END AS match_type,
       semantic_sim
  FROM scored
 WHERE is_exact OR semantic_sim >= 0.55
 ORDER BY is_exact DESC, semantic_sim DESC
 LIMIT 20;


-- ============================================================================
-- PATTERN 2: Hybrid ScaNN + BM25 (`pg_textsearch`) + RUM Ordered Search (RRF)
-- ============================================================================
CREATE TABLE IF NOT EXISTS indexed_events (
    event_id      UUID PRIMARY KEY DEFAULT uuidv7(),
    source_key    TEXT NOT NULL,
    occurred_at   TIMESTAMPTZ NOT NULL,
    raw_text      TEXT NOT NULL,
    tsv_text      TSVECTOR GENERATED ALWAYS AS (to_tsvector('english', raw_text)) STORED,
    embedding     vector(768) NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_events_scann
    ON indexed_events USING scann (embedding cosine) WITH (mode = 'AUTO', quantizer = 'sq8');

-- `pg_textsearch` `<@>` returns NEGATIVE BM25 scores: filter `< 0` and order `ASC`!
CREATE INDEX IF NOT EXISTS idx_events_bm25
    ON indexed_events USING bm25 (raw_text);

-- RUM index attaching `occurred_at` for zero-heap-sort phrase + recency ordering:
CREATE INDEX IF NOT EXISTS idx_events_rum_ts
    ON indexed_events USING rum (tsv_text rum_tsvector_addon_ops, occurred_at)
    WITH (attach = 'occurred_at', to = 'tsv_text');

WITH q AS MATERIALIZED (
    SELECT google_ml.embedding('text-embedding-005', $1)::vector(768) AS vec
),
sem AS (
    SELECT event_id, ROW_NUMBER() OVER (ORDER BY embedding <=> (SELECT vec FROM q)) AS rnk
      FROM indexed_events ORDER BY embedding <=> (SELECT vec FROM q) LIMIT 25
),
lex_bm25 AS (
    SELECT event_id, ROW_NUMBER() OVER (ORDER BY raw_text <@> $2 ASC) AS rnk
      FROM indexed_events WHERE (raw_text <@> $2) < 0
     ORDER BY raw_text <@> $2 ASC LIMIT 25
),
rum_recent AS (
    SELECT event_id, ROW_NUMBER() OVER (ORDER BY occurred_at <=> clock_timestamp()) AS rnk
      FROM indexed_events WHERE tsv_text @@ phraseto_tsquery('english', $2)
     ORDER BY occurred_at <=> clock_timestamp() LIMIT 25
),
rrf_candidates AS (
    SELECT e.event_id, e.source_key, e.occurred_at, e.raw_text,
           (COALESCE(1.0 / (60 + sem.rnk), 0) +
            COALESCE(1.0 / (60 + lex_bm25.rnk), 0) +
            COALESCE(1.0 / (60 + rum_recent.rnk), 0)) AS rrf_score
      FROM (
          SELECT event_id FROM sem
          UNION SELECT event_id FROM lex_bm25
          UNION SELECT event_id FROM rum_recent
      ) u
      JOIN indexed_events e USING (event_id)
      LEFT JOIN sem USING (event_id)
      LEFT JOIN lex_bm25 USING (event_id)
      LEFT JOIN rum_recent USING (event_id)
     ORDER BY rrf_score DESC
     LIMIT 15
)
SELECT event_id, source_key, occurred_at, rrf_score,
       ai.rank(
           prompt => format('Score 1-100 relevance to query [%s]: %s', $1, left(raw_text, 1500))
       ) AS semantic_rank_score
  FROM rrf_candidates
 ORDER BY semantic_rank_score DESC;


-- ============================================================================
-- PATTERN 3: Batched Semantic Entity Resolution Join (`LATERAL` Prune + `ai.if`)
-- ============================================================================
WITH candidate_pairs AS (
    SELECT s.record_id, s.raw_label, s.metric_value,
           t.entity_id, t.canonical_name, t.category_label
      FROM incoming_records s
      JOIN LATERAL (
          SELECT entity_id, canonical_name, category_label
            FROM canonical_entities t
           ORDER BY t.embedding <=> s.embedding
           LIMIT 3
      ) t ON TRUE
     WHERE s.batch_window = $1
     LIMIT 40
)
SELECT record_id, raw_label, metric_value, entity_id, canonical_name
  FROM candidate_pairs
 WHERE ai.if(
     prompt => format(
         'Do raw label "%s" and canonical entity "%s (%s)" refer to the same real-world entity?',
         raw_label, canonical_name, category_label
     ),
     batch_size => 20
 );


-- ============================================================================
-- PATTERN 4: Grounded SQL Aggregation Gated by `ai.if()` (Exact SQL Math)
-- ============================================================================
WITH q AS MATERIALIZED (
    SELECT google_ml.embedding('text-embedding-005', $1)::vector(768) AS vec
),
candidate_observations AS (
    SELECT o.obs_id, o.entity_id, o.note_text
      FROM entity_observations o
     ORDER BY o.embedding <=> (SELECT vec FROM q)
     LIMIT 50
),
verified_entities AS (
    SELECT DISTINCT c.entity_id
      FROM candidate_observations c
     WHERE ai.if(
         prompt => format('Does observation confirm condition [%s]? Text: %s', $1, left(c.note_text, 1200)),
         batch_size => 25
     )
)
SELECT COUNT(e.entity_id) AS matched_entity_count,
       COALESCE(SUM(e.quantitative_value), 0) AS exact_total_value
  FROM verified_entities v
  JOIN entities e USING (entity_id);


-- ============================================================================
-- PATTERN 5: In-SQL Multi-Series Forecasting (`TimesFM 2.0`)
-- ============================================================================
CREATE UNLOGGED TABLE IF NOT EXISTS forecast_scratch AS
SELECT series_id, forecast_timestamp, forecast_value, confidence_level_80_upper
  FROM ai.forecast(
      model_id => 'timesfm-2.0',
      data => (
          SELECT series_id, obs_date, observed_value
            FROM metric_history
           WHERE obs_date >= CURRENT_DATE - 180
      ),
      timestamp_col => 'obs_date',
      data_col => 'observed_value',
      id_cols => ARRAY['series_id'],
      horizon => 21
  );


-- ============================================================================
-- PATTERN 6: PG 18 Cycle-Safe Recursive Graph + Streaming Apache Iceberg Scan
-- IMPORTANT: Never call `google_columnar_engine_add()` on Iceberg in Express!
-- ============================================================================
CREATE INDEX IF NOT EXISTS idx_graph_edges_covering
    ON graph_edges (src_node_id, edge_type) INCLUDE (dst_node_id);

WITH RECURSIVE reachability (node_id, node_key, hop_depth) AS (
    SELECT node_id, node_key, 0
      FROM graph_nodes
     WHERE node_key = $1
    UNION ALL
    SELECT e.dst_node_id, n.node_key, r.hop_depth + 1
      FROM reachability r
      JOIN graph_edges e
        ON e.src_node_id = r.node_id
       AND e.edge_type = ANY($2::text[])
      JOIN graph_nodes n
        ON n.node_id = e.dst_node_id
     WHERE r.hop_depth < 2
)
SEARCH BREADTH FIRST BY node_id SET bfs_ord
CYCLE node_id SET is_cycle USING visited_path,
neighborhood AS (
    SELECT node_key, MIN(hop_depth) AS min_hop
      FROM reachability
     WHERE NOT is_cycle
     GROUP BY node_key
)
SELECT nb.node_key, nb.min_hop,
       COUNT(s.span_id) AS error_count_7d,
       (ARRAY_AGG(s.error_message ORDER BY s.event_ts DESC))[1] AS latest_error
  FROM neighborhood nb
  LEFT JOIN iceberg_telemetry_spans s
    ON s.node_key = nb.node_key
   AND s.dt_day >= CURRENT_DATE - 7
   AND s.partition_scope = $3
   AND s.status_code = 'ERROR'
 GROUP BY nb.node_key, nb.min_hop
 ORDER BY error_count_7d DESC, nb.min_hop ASC;


-- ============================================================================
-- PATTERN 7: Thin Relational State + External GCS Object Pointers (`gcs_uri`)
-- Applies to ANY workload handling binary objects >64KB (documents, images,
-- video, audio, scientific/CAD artifacts). Zero `BYTEA` or base64 blobs!
-- ============================================================================
CREATE TABLE IF NOT EXISTS managed_objects (
    object_id            UUID PRIMARY KEY DEFAULT uuidv7(),
    scope_id             TEXT NOT NULL,
    params_sha256        TEXT NOT NULL,
    status               TEXT NOT NULL CHECK (status IN ('QUEUED', 'UPLOADING', 'PROCESSING', 'READY', 'FAILED')),
    gcs_uri              TEXT NOT NULL, -- e.g. gs://<bucket>/tenants/<owner>/<app>/assets/<uuid>.ext
    content_type         TEXT NOT NULL,
    byte_size            BIGINT,
    object_sha256        TEXT,
    lineage_path         ltree NOT NULL, -- e.g. 'root.v1.derived_a.rev2'
    summary_text         TEXT,
    quality_metric       NUMERIC(10, 4),
    owner_email          TEXT NOT NULL,
    multimodal_embedding vector(1408),   -- `multimodalembedding@001` once READY
    created_at           TIMESTAMPTZ NOT NULL DEFAULT clock_timestamp(),
    UNIQUE (scope_id, params_sha256)     -- Natural idempotency key preventing duplicate jobs
);

ALTER TABLE managed_objects ENABLE ROW LEVEL SECURITY;
ALTER TABLE managed_objects FORCE ROW LEVEL SECURITY;

CREATE POLICY managed_objects_owner_rls ON managed_objects
    USING (owner_email = current_setting('app.iap_user_email', true));

CREATE INDEX IF NOT EXISTS idx_managed_objects_lineage
    ON managed_objects USING gist (lineage_path);

-- Attach ScaNN ONLY when `managed_objects` >= 2,000 rows:
CREATE INDEX IF NOT EXISTS idx_managed_objects_multimodal_scann
    ON managed_objects
    USING scann (multimodal_embedding cosine)
    WITH (mode = 'AUTO', quantizer = 'sq8');

-- 7A. Concurrent Worker Claim (`FOR UPDATE SKIP LOCKED`):
WITH claimed AS (
    SELECT object_id
      FROM managed_objects
     WHERE status = 'QUEUED'
     ORDER BY object_id ASC
     FOR UPDATE SKIP LOCKED
     LIMIT 1
)
UPDATE managed_objects m
   SET status = 'PROCESSING'
  FROM claimed
 WHERE m.object_id = claimed.object_id
RETURNING m.object_id, m.scope_id, m.gcs_uri, m.lineage_path::text;

-- 7B. Multimodal Similarity + Structured Metric Filter + Batched `ai.if()` Check:
WITH q AS MATERIALIZED (
    SELECT google_ml.embedding('multimodalembedding@001', $1)::vector(1408) AS vec
),
top_objects AS (
    SELECT m.object_id, m.gcs_uri, m.summary_text, m.quality_metric, m.lineage_path
      FROM managed_objects m, q
     WHERE m.status = 'READY'
       AND m.scope_id = $2
       AND m.quality_metric >= $3::numeric
     ORDER BY m.multimodal_embedding <=> q.vec
     LIMIT 20
)
SELECT object_id, gcs_uri, quality_metric, lineage_path::text,
       ai.if(
           prompt => format('Does summary satisfy policy criteria [%s]? Summary: %s', $4, COALESCE(summary_text, '')),
           batch_size => 20
       ) AS policy_compliant
  FROM top_objects;
