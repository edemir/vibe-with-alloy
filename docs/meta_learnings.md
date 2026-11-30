# Meta-Learnings: Designing, Proving & Evaluating Enterprise "Vibe-Coding" Systems

> [!NOTE]
> Distilled from building, formally verifying (Z3 SMT), and empirically benchmarking (`A/B` blind subagent runs) the **Shared-Project AlloyDB Express + Cloud Run Vibe Factory** (`alloydb-ai-search` + `vibe-express-shared`).

---

## 1. Separate *Velocity* (Skills) From *Physics* (Substrate Enforcement)
* **The Trap:** Treating `SKILL.md` instructions or system prompts as a security, data-protection, or FinOps boundary. Prompts are probabilistic; a confused or prompt-injected coding agent *will* eventually emit `DROP TABLE`, open `--allow-unauthenticated`, or wire a 5-minute `SELECT 1` health check.
* **The Meta-Rule:**
  * **Skills exist for first-turn velocity** — getting the agent onto the Golden Path (`connect_timeout=35`, PgBouncer `:6432`, `wakeUpSingleflight`, `ScaNN sq8`) without trial-and-error.
  * **Infrastructure enforces non-negotiable invariants** — brokered MCP extracting identity from signed OIDC headers (never LLM tool args), GCP Org Policies, resource-scoped `actAs`, PostgreSQL role `CONNECTION LIMIT` caps, and superuser event triggers.

---

## 2. Formalize Early: "Obvious" Cloud & SQL Guardrails Break at the Seams
Encoding prose architecture rules into **Z3 (`QF_SLIA` Strings, Bounded Model Checking, Timed Automata)** uncovered **9 real exploits and liveness bugs** that looked completely sound on a whiteboard:

| Failure Class | Why Prose Review Missed It | Generalizable Engineering Lesson |
| :--- | :--- | :--- |
| **1. String-Prefix IAM Collisions** (`vibe-<owner>-<app>`) | Humans test `maya` vs. `bob`; Z3 immediately tested `uwx-x` vs. `uwx` (`app = x-z`), proving `startsWith('vibe-uwx-x-')` crosses tenant walls. | **Never write prefix-based IAM/CEL rules unless the identifier grammar is formally injective** (forbid delimiter characters inside tokens, use `--` separators, and bind immutable Resource Tags). |
| **2. Multi-Step SQL Escape Hatches** (`ON sql_drop` V1 trigger) | V1 checked `schema_name = 'public'` and a custom GUC. Z3 chained 2-step sequences (`SET SCHEMA _vibe_recycle_bin` → `DROP TABLE`, `PGC_USERSET` GUC spoofing, `TRUNCATE`, `DROP COLUMN`). | **Verify state-machine closures, not single statements.** If an error message tells an agent *"Move to recycle bin instead,"* guard the recycle bin too. |
| **3. Observer-Mutated Metric Loops** ("Sleep-Safe" hourly `pg_dump`) | Checking `max(postgresql/backends)` over `60m` before running an hourly dump looks sleep-safe — until `pg_dump` itself increments `backends` and adds a `15m` wake tail inside the *next* hour's `60m` window, waking the DB forever. | **Scale-to-zero maintenance gates must observe strictly exogenous user metrics** (e.g., Cloud Run IAP request count), never metrics mutated by the maintenance job itself. |
| **4. Vacuous `UNSAT` Proofs** | Contradictory SMT axioms prove *anything* `UNSAT`. | **Every formal safety proof requires a paired `SAT` non-vacuity check** proving legitimate workflows still succeed. |

---

## 3. Scale-to-Zero Flips Multi-Tenancy Math Upside Down
* **Old Cloud Intuition:** Databases are expensive permanent nouns (`$250+/mo`), so cram 50 internal apps into schemas of one shared Postgres instance — OR create 1,000 separate GCP projects for isolation.
* **New Scale-to-Zero Reality:** Control-plane sprawl (GCP project vending, 7-minute Vertex AI IAM propagation, VPC-SC perimeter limits) is expensive, whereas **paused physical database clusters (`$0.00/hr` compute) are nearly free**.
* **Winning Pattern:** **One Shared Control-Plane Project (`prj-vibe-factory`) + Physically Isolated Per-App Data Enclaves** (1 Express cluster + 1 Runtime SA + 1 GCS Managed Folder per app), governed by brokered ABAC.

---

## 4. Skill Architecture: Trigger on *Problem Physics*, Split *What* From *Where*
1. **Write Trigger Descriptions in the User's Problem Vocabulary, Not Vendor Plumbing:**
   Users never prompt *"Configure PgBouncer and `rum_tsvector_addon_ops`."* They prompt *"Match YouTube video hooks to Google Ads PMax campaigns"* or *"Deduplicate vendor spend CSVs."* Skills must trigger on **computational shape** + explicit **`Don't use for...` negative fences** so generic SQLite/Firestore/Spanner tasks aren't hijacked.
2. **Orthogonal Skill Composition (`Capability ⊥ Platform`):**
   Splitting `alloydb-ai-search` (*how to compute in PG 18*) from `vibe-express-shared` (*how to provision & ship on Cloud Run*) kept existing-DB SQL tasks free of Cloud Run YAML clutter while still catching the Cloud Run ephemeral-SQLite trap on plain CRUD apps (`100%` exact-match F1 across all 4 quadrants).

---

## 5. Teach Restraint, Not Just Capabilities (Avoiding the "35-MSA `ScaNN` Meme")
Left unchecked, capability skills encourage **cargo-cult over-engineering** — slapping quantized ANN indexes onto 35 documents (`~600` rows) where a `<2ms` exact sequential scan gives 100% recall. Production-grade skills need three grounding anchors:
1. **Cardinality Gates:** Explicit row-count bands (`<2k` rows = exact scan, **forbid** ANN/BM25 indexes; `2k–10k` = `AUTO` flags; `>10k` = full `ScaNN sq8` + `BM25`/`RUM` funnel before `ai.if`).
2. **Semantic Layer First (`QueryData` Context Sets):** Non-technical vibe coding fails on real enterprise tables without shared business definitions (`ARR`, `churn`, `ROAS`). Declarative Context Sets (`templates`, structured + `ai.if` `facets`, `pg_trgm`/vector `value_searches`) prevent two apps from reporting two different numbers while composing cleanly with Postgres `FORCE ROW LEVEL SECURITY`.
3. **Thin Relational State + Heavy Object Pointers:** Pairing `<200 MB` of transactional metadata, `ltree` lineage, `FOR UPDATE SKIP LOCKED` queues, and `1408d` multimodal vectors in AlloyDB with raw MP4/image bytes in GCS turns a `20 GB`-capped database into a multi-terabyte creative/marketing studio with `2-second` backups.

---

## 6. Evaluate *Trigger + Plan + LTL Trajectory* — and Watch Grader Precision
Running blind subagents across a 4-quadrant matrix (`Capability`, `Platform`, `Compositional`, `Hard Negative`) + an unskilled baseline taught three practical lessons on agent evals:
1. **Output Grading Alone Misses Process Failures:** Linear Temporal Logic (LTL) checks over tool traces (`lookup_skill < write_to_file`, no speculative `get_skill_resources`, `vibe_safe_migrate.sh` before DDL, `vibe_lint.py` before deploy) catch unsafe agent habits even when final code looks plausible.
2. **Trajectory Step Count Exposes Missing Skill Tooling:** Seeing compositional subagents spend `5` extra bash/view steps hunting for workspace slug logic led us to bundle `vibe_workspace_spec.py` inside the skill — cutting end-to-end build steps by **50% (`30 → 15` steps)** on the very next complex app (`BOTH-05`).
3. **Calibrate Antipattern Graders Against Conscientious Agents:** Good agents write negative unit tests (`assertNotIn("BYTEA")`), SQL comments (`-- Omit USING scann below 2k rows`), and architectural rationales (`"Replaces legacy alloydb_ai_nl"`). Naive substring regexes punish conscientious agents unless comments, markdown docs, and negative test assertions are scoped out.

---

## 7. Product Thesis: "Inverting the Enterprise IT Funnel"
Non-technical builders (RevOps, Legal Ops, Paid Growth) don't fail because they lack Python syntax — they fail when tools start from blank schemas instead of real corpora/media, expose sharp irreversible knives, or hide row-level permissions inside code diffs.

When **Context Sets** ground the math, **Ring-1/2 shields** make every mistake reversible, **IAP persona switchers** make security visually verifiable, and **Express + Cryo-Freeze** drop idle cost to `~\$0.01/mo`, IT no longer has to gatekeep ideas at the front door — **business teams can safely test 100 workflows in the wild, and Engineering only invests in the 2% that auto-graduate through real adoption.**
