# Sentinel v2 — Full Context & Build Guide (for a fresh session)

> **Read me first.** You are a new assistant with zero prior knowledge of this project.
> This document is your complete briefing: what Sentinel is, why it exists, what already
> works, what we are building next, every key design decision and its rationale, the
> design questions already resolved (so you don't reopen them), the build order, and how
> to verify your work. When this document and the code disagree, trust the code and flag
> the drift.
>
> **Companion documents:**
> - `PROJECT_STATUS_REPORT.md` (repo root) — exhaustive detail on the **v1** system that
>   already exists. This file summarizes it; that file is the ground truth for v1 internals.
> - Two external theory docs (Claude Docs, not in-repo) cover the deep concepts — their
>   content is reproduced in condensed form in sections 6–8 below, so you do **not** need them.

---

## 1. What Sentinel is (identity, vision, aim)

**Sentinel** is a network intrusion detection system with a full-stack explainable dashboard.
It ingests network **flow** records (summaries of machine-to-machine conversations, not raw
packets), and for each slice of traffic answers two questions:

1. **Is this an attack?** (binary, with a probability)
2. **If so, which MITRE ATT&CK stage is it?** (reconnaissance, brute force, lateral movement, …)

**Vision (v2):** not "a cheaper Darktrace/Vectra." Those are closed commercial products that
output a black-box risk score. Sentinel's single differentiator is the opposite:

> **A transparent, kill-chain-aware engine that names the attack stage, proves WHY (specific
> flows + specific features), enforces valid stage ORDERING, and FORECASTS the next stage with
> a calibrated probability — reproducibly, on open data.**

That is both the strongest **research** framing (an open, benchmarkable artifact the field
lacks) and the strongest **product** framing (the explainability + forecasting layer analysts
need downstream of whatever detector they already run).

**Aim of the current work:** rebuild the **backend from scratch** as "Sentinel v2," evolving the
model from per-window snapshots toward an **edge-level, streaming, temporal** architecture, and
adding three capabilities commercial tools under-serve: **kill-chain ordering**, **next-stage
forecasting with calibration**, and **hours-not-days per-deployment adaptation**.

---

## 2. Current state — what v1 is and what already works

v1 is **built and working** (see `PROJECT_STATUS_REPORT.md` for full internals). Summary:

- **Pipeline:** parse CSV → 60-second windows → 21 hand-engineered features/window → build a
  per-window graph (nodes = IPs, edges = flows) → sequence of 20 graphs → model.
- **Detector — "WorldModel":** a hand-written **GAT** (Graph Attention Network, 4 heads, no
  PyTorch Geometric dependency — deliberately, to avoid Windows install pain) produces a
  128-dim embedding per window; a **2-layer LSTM** over 20 windows produces one summary; a
  linear head + sigmoid → attack probability. Validated: **mean LODO ROC-AUC 0.9707**.
- **Stage classifier — decoupled LightGBM:** a separate shallow tree model predicts the MITRE
  stage from the raw 21 features of attack windows. **This decoupling is the project's key
  finding** (see §5).
- **Backend:** FastAPI, one real endpoint `POST /api/analyze` (multipart CSV upload → full
  pipeline → dashboard JSON). Loads two checkpoints at startup.
- **Explainability:** real SHAP (TreeExplainer) on the stage classifier; GAT attention weights
  surfaced per alert.
- **Frontend:** React + Vite, 15 components (attack graph, MITRE stages, timeline, SHAP panel,
  narrative). Not the focus of the v2 backend rebuild.

**Key v1 facts a builder needs:**
- 21 features are canonical in `backend/app/config.py → FEATURE_NAMES`. Window = 60s. Seq = 20.
- Feature scaling is **fixed-bounds min-max**, mode `linear` (beats `log` on aggregate; see config).
- Graph node/edge features **must be scaled** — feeding raw values broke training (ROC-AUC
  inverted to 0.41). This was the hardest-won lesson in v1.
- Run backend: from `backend/`, `venv\Scripts\python -m app.main` (NOT `python app/main.py` —
  the package import `from app import config` requires module invocation).

---

## 3. Why v2 (the problem with v1, and with "just use Vectra")

- **v1's deep MITRE head failed.** Trying to predict the stage from the binary LSTM summary
  scored macro-F1 ≈ 0.16 and got Credential Access right 0% of the time. The embedding trained
  for "attack or not" discards the detail needed for "which kind." → Decoupling fixed it (§5).
- **v1 is batch, not streaming.** It processes a finished CSV; real networks are continuous.
- **v1's graph is node-centric** but in network data the malicious thing is the **flow (edge)**,
  not the IP (node).
- **"Vectra already does everything"** — it does, as a *closed product*. It cannot be
  reproduced, benchmarked, built on, or deployed without their sensors, and its reasoning is
  opaque. The research world has no open equivalent. Sentinel's value is **transparency +
  stage-order reasoning + calibrated forecasting on open data** — not breadth.

---

## 4. v2 target architecture — the seven blocks

```
Live flows ──► [1] Data & streaming ──► [2] Incremental graph store
   ──► [3] Detector (edge-aware temporal GNN) ──► [4] Stage attributor + SHAP
   ──► [5] Kill-chain sequencer ──► [6] Calibrated forecaster ──► [7] Explainable alert
                         ▲
        [per-deployment calibration re-centers blocks 3 & 6, no retrain]
```

1. **Data & streaming** — tail a live flow source (Zeek `conn.log` / NetFlow / Kafka) emitting
   one flow at a time; a short watermark buffer absorbs out-of-order arrivals. Keep the batch
   CSV path for reproducible benchmarks. Reuse v1's `flexible_parser` + `CoverageReport`.
2. **Incremental graph store** — ONE in-memory graph, mutated in place: `add(flow)` (O(1)),
   `evict(now)` (sliding window), `subgraph(seed, hops, cap)` (bounded threat subgraph),
   `prune()`. Rule: every op's cost scales with new/expiring/flagged flows, NEVER total size.
   **If TGN: per-node memory vectors live here too** (see §6, critical).
3. **Detector — edge-aware temporal GNN.** Replace node-centric GAT with **E-GraphSAGE**
   (classify edges/flows, not windows) and the window-LSTM with **TGN per-node memory**
   (streaming, no rebuilds). See §6–7.
4. **Stage attributor + explainability** — keep a gradient-boosted tree (LightGBM default;
   **benchmark CatBoost** on rare stages). Exact SHAP + top attended flows = evidence bundle.
5. **Kill-chain sequencer** — enforce valid stage order, reject regressions, smooth noise.
   Ship a rule-based transition guard first; upgrade to HMM/CRF. One of the three novelties.
6. **Calibrated next-stage forecaster** — predict the next stage + when, with a probability you
   can trust. Transition table → small sequence model. **Temperature scaling**; report **ECE**
   and a reliability diagram. Second novelty.
7. **Explainable alert** — stage · evidence (features + flows) · forecast. The output artifact.

Plus a **corroboration gate** (see §8, Q2): don't alert on a single suspicious edge; require the
incident subgraph to accumulate enough consistent suspicious mass. Cuts single-edge false positives.

---

## 5. Key design decisions & rationale (do NOT silently reverse these)

- **Keep the 2-stage decoupling (detector separate from stage classifier).** This is the
  project's research contribution: *representations optimized for binary detection destroy the
  information needed for fine-grained stage attribution.* Reproducible, citable. Never collapse
  back into one end-to-end head "for elegance."
- **Keep a tree model for the stage head.** Trees give **exact** additive SHAP; deep tabular
  nets give approximations and need data you don't have. Transparency is the whole thesis — do
  not trade it for a fraction of a point. Benchmark **LightGBM vs CatBoost** on low-support
  stages; pick by macro-F1 on rare classes, behind one swappable interface.
- **Move detector to edge-level (E-GraphSAGE).** The attack is the flow; per-flow verdicts are
  finer, better-labelled (CIC labels every flow), and truer to the data.
- **Move temporal modeling to per-node memory (TGN).** Event-driven = native streaming, no
  rebuilds, keeps fine-grained time. **This is NOT optional for slow attacks — see §8 Q1.**
- **Carry v1's hard-won lessons forward:** always scale graph features; preserve anomaly spikes
  (mean+max pooling lesson); don't let softmax attention erase magnitude (volumetric bypass).
- **Per-deployment adaptation re-calibrates, never retrains** (see §8 Q-calib).

---

## 6. Concept: Temporal Graph Networks (TGN), plainly

The one idea: **every node (machine) carries a fixed-size memory vector** — a running summary of
everything it has done. The loop, per flow event:

1. **Event:** a new flow arrives between two machines.
2. **Message:** build an update from `[memory(src), memory(dst), edge_features,
   time_encoding(time since each was last active)]`. *Time encoding* turns "7 seconds ago" into
   numbers; recency is itself a signal.
3. **Memory update:** feed the message through a `GRUCell` (a small gate that mixes new info into
   old memory) → refreshed memory for each machine.
4. **Embedding + predict:** to judge a flow, read the two machines' memories (optionally mixed
   with a neighbour via one SAGE layer) → classify.

**Training rule people get wrong:** for each flow, compute the loss **before** updating memory
(predict from the past, never peek), then update. Predict first, remember second.

**Minimal from-scratch pieces:** a memory store `{node → vector}` + `{node → last_seen}`; a
message function (start as plain concatenation); a `GRUCell` updater; an embedding + linear head.

---

## 7. Concept: E-GraphSAGE (edge-level), plainly

Standard **GraphSAGE**: each node summarizes itself by aggregating its neighbours' descriptions
(mean/max), combined with its own, through a small learnable layer; stack twice.

**E-GraphSAGE** (Lo et al., 2022) — the network-security twist:
1. Node features start as a **constant** (all-ones) — an IP has no inherent meaning.
2. Each node aggregates the **edge** (flow) features of its incident edges — bytes, packets,
   duration, flags.
3. An edge's final description = **its two endpoint node embeddings joined**.
4. **Classify each edge (flow)** as benign / attack-type.

**Attention vs mean pooling:** mean = average all neighbours equally (stable, but dilutes a lone
critical signal); attention = learn a weight per neighbour (focuses on the needle, but softmax
normalizes away *magnitude*, which is why v1 bolts a raw-volume bypass back on). Good contribution:
run both under identical LODO and show which wins per attack type (scans/brute-force favour
attention; volumetric floods favour keeping magnitude).

**From-scratch pieces:** `SAGELayer` (mean-pool incident `edge_attr`, pass `concat(own, agg)`
through `Linear+ReLU`); `EdgeHead` (`concat(h_src, h_dst)` → class logits). Reuse v1's
`window_to_tensors` for `edge_index`/`edge_attr`; only node-init (ones) and output granularity
(per-edge) change.

---

## 8. Resolved design questions (closed loopholes — do not reopen)

**Q1 — Single edges are meaningless; what if meaning emerges from several edges, possibly
minutes apart, and we've pruned the early one?** VALID concern.
- *Spatial* multi-edge context is already handled by E-GraphSAGE (an edge is classified using
  its neighbourhood, not alone).
- *Temporal* context across the eviction boundary is the real gap, and it is **why TGN memory is
  mandatory, not optional.** You prune the **raw edge** for compute bounds, but the **per-node
  memory persists** the salient signal. When the later edge touches the same node, its memory
  still encodes the earlier suspicious activity.
- The sliding-window horizon must exceed the attack's inter-edge gap; slow attacks (lateral
  movement dwells for hours) are covered by memory (slow decay), not by minutes-long raw windows.
- **Residual limit (honest):** fixed-size memory can wash out a very weak early signal under
  heavy benign traffic. Mitigate with relevance-based eviction (keep suspicious nodes longer) and
  the GRU's learned retention. Bounded, not perfect — but no silent hole.
- **Implication:** a stateless per-window edge classifier (E-GraphSAGE with no temporal carrier)
  WILL regress on slow attacks. Always pair edge-level detection with a temporal carrier
  (TGN memory, or v1's window-LSTM as a fallback).

**Q2 — After flagging an edge, do we build its subgraph and pass it to an LSTM that re-decides
attack/benign?** NO. The detector already decided. The subgraph is for (1) analyst evidence,
(2) the input unit to the stage classifier, (3) narrative/forecaster context. **Add instead a
corroboration gate:** fire an alert only when the subgraph accumulates enough consistent
suspicious mass (multiple corroborating edges), optionally scored by a tiny GNN over the
subgraph. This reduces single-edge false positives and captures "meaning from several edges."

**Q3 — Will it survive millions of logs even with pruning?** Layered truth:
- The model is cheap; pruning bounds graph + memory state → survives *conceptually* indefinitely.
- A single-process Python prototype does **thousands** of flows/sec, not millions. State that honestly.
- Scaling to millions needs **horizontal sharding** (partition by IP-hash across workers; attacks
  are mostly local so cross-shard traffic is rare — mirrors v1's disjoint-union batching),
  **batching**, and **sampling** (full detail only on flagged subgraphs). That scaling story is
  itself a systems contribution; do not hand-wave it.

**Q-calib — "Which model do I center" for per-deployment adaptation?** You do NOT retrain the
neural net per network (that's Darktrace's slow 7-day baseline you're beating). You re-center
**three cheap things**, weights frozen: (1) the **feature-scaling bounds**, (2) the **decision
threshold**, (3) the **temperature scalar** for probability calibration. Observe a few hours of
the new network's benign traffic, recompute those three. "Transfer the model, calibrate the
context." You cannot get another org's / Darktrace's real baselines (confidential) — generate
your own with **Zeek on a VM lab** (§9).

---

## 9. Data strategy (honest)

No API gives real breached-org flows or commercial-vendor baselines — confidential, stop looking.

| Source | Use for |
| --- | --- |
| CIC-IDS-2017 / 2018 | Primary training + LODO evaluation (keep) |
| CTU-13 / UNSW-NB15 / ToN-IoT | A second public dataset for the generalisation claim (reviewers require) |
| **Zeek on a VM lab** | A real, legal, reproducible live stream; modern encrypted traffic (TLS 1.3/QUIC) CIC lacks; your per-deployment-calibration demo |
| Self-run attacks (nmap, hydra, slowloris) in that lab | Modern, self-labelled attack traffic |

Available CIC day files already in repo: `backend/data/raw/*_plus.csv` (full) and `*_slice*.csv`
(smaller). `backend/data/samples/mock_cicids.csv` is a tiny malformed-row fixture.

---

## 10. Build order (each phase ends demoable)

1. **Edge-level detector on static graphs** (E-GraphSAGE, Step A) — prove it matches/beats v1
   under LODO. Biggest payoff, lowest risk.
2. **Stage attributor + SHAP** — keep tree head, add CatBoost benchmark (most exists from v1).
3. **Rule-based kill-chain guard** — 10 lines, fixes the "Impact before Recon" bug, strong demo.
4. **Transition-table forecaster + calibration** — add ECE + reliability diagram.
5. **Streaming + incremental graph** — Zeek lab, live ingestion, in-place graph.
6. **Per-deployment calibration demo** — train on CIC, calibrate to Zeek lab in hours, show it holds.
7. **Stretch:** TGN memory (Step B), HMM/CRF sequencer, LSTM/seq forecaster, corroboration GNN.

**Note:** TGN (step 7) closes the Q1 loophole; until it's in, keep v1's window-LSTM as the
temporal carrier so slow attacks aren't dropped.

---

## 11. Evaluation plan (what makes it a paper, not a demo)

- **Detector:** LODO ROC-AUC + per-flow precision/recall vs TWO baselines — plain gradient-boosted
  trees on flow features (no graph) and one published graph-NIDS method. Multiple seeds + CIs.
- **Stage attributor:** macro-F1 weighted to low-support stages; LightGBM-vs-CatBoost table.
- **Sequencer:** reduction in impossible-order predictions; stage-accuracy gain.
- **Forecaster:** next-stage top-1/top-2 accuracy + ECE + reliability diagram.
- **Adaptation:** detection quality after hours-only calibration on the Zeek lab vs full retrain.
- **Second dataset:** repeat headline on CIC-IDS-2018 or CTU-13.
- **Optional, high value:** a 5–10 person analyst study ("explain this incident from the
  dashboard alone") — turns an ML paper into a security-venue paper (RAID / ACSAC / CCS AISec).

---

## 12. Repo layout & environment

```
Introspect-AI/
├── backend/
│   ├── app/
│   │   ├── main.py                  # FastAPI entry (run: python -m app.main from backend/)
│   │   ├── config.py                # 21 FEATURE_NAMES, window=60s, seq=20, scaling, seed=42
│   │   ├── schemas.py               # Pydantic contracts (NetworkEvent, GraphWindow, MitreStage…)
│   │   ├── ingestion/               # parser.py (strict), flexible_parser.py (upload), schema.py (aliases, CoverageReport)
│   │   ├── features/extractor.py    # windowing + 21-feature extraction
│   │   ├── graph/builder.py         # GraphWindow construction (+ converter.py → tensors)
│   │   ├── models/                  # gat.py, lstm.py, world_model.py, seeding.py
│   │   ├── stage_classifier.py      # RF/XGB/LightGBM stage classifier (LightGBM deployed)
│   │   ├── pipeline/                # analyzer.py (orchestrator), scenario_builder.py (dashboard JSON)
│   │   ├── mitre/ correlation/ forecasting/ explainability/ reconstruction/   # post-analysis subsystems
│   ├── train.py                     # full training; owns make_blocked_folds, create_sequences
│   ├── holdout_sweep.py             # LODO cross-day eval
│   ├── sweep_thresholds.py deploy.py diagnose_mitre_cm.py
│   ├── checkpoints/ data/ tests/ requirements.txt
├── src/                             # React frontend (not the v2 backend focus)
├── PROJECT_STATUS_REPORT.md         # exhaustive v1 ground truth
└── SENTINEL_V2_CONTEXT.md           # this file
```

- **Python 3.12** (pinned; pydantic-core has no cp314 wheel). Deps in `backend/requirements.txt`
  (torch listed last — install order matters).
- **Run backend:** `cd backend` then `venv\Scripts\python -m app.main` → http://localhost:8000
  (docs at `/docs`). **Not** `python app/main.py`.
- **Run tests:** from `backend/`, `venv\Scripts\pytest tests/ -v`.
- **Determinism:** seeds set via `app/models/seeding.py → set_seed()` (torch/random/numpy),
  `GLOBAL_SEED = 42`. v1 enforced a determinism gate — keep it.
- Platform is Windows; shell is PowerShell. PyTorch Geometric was intentionally avoided.

---

## 13. How to use this document

If you are a fresh session picking up the v2 backend build:
1. Read this file top to bottom, then skim `PROJECT_STATUS_REPORT.md` for v1 internals.
2. Confirm the current code state before trusting any claim here (read the actual files).
3. Start at §10 phase 1 (E-GraphSAGE on static graphs) unless told otherwise.
4. Preserve the decisions in §5 and the resolved questions in §8 — they are settled; reopen only
   with new evidence, and say so explicitly.
5. The thesis is **transparency + stage-order reasoning + calibrated forecasting on open data.**
   Every design choice serves that. When in doubt, favour the interpretable option.
