# Sentinel — Session Handoff (chat recap)

> **Purpose.** A complete recap of the working session so you (or a new chat) can resume
> without starting from zero. It records what was discussed, what was decided, what was
> produced, and what's open. For the project's design/build detail, see the two companion
> files it points to.

**Project:** Sentinel AI — explainable network intrusion detection (ML backend + React dashboard).
**Repo:** `C:\Users\Acer\Desktop\Introspect-AI` · **Branch:** `batching-work` · **Platform:** Windows / PowerShell · **Python:** 3.12.

---

## 1. The three documents that already exist (read these first)

| Document | Where | What it holds |
| --- | --- | --- |
| **PROJECT_STATUS_REPORT.md** | repo root | Exhaustive ground truth on the **v1** system that's already built and working. |
| **SENTINEL_V2_CONTEXT.md** | repo root | Full from-scratch build guide for **v2**: vision, 7-block architecture, key decisions + rationale, resolved design questions, build order, evaluation plan. The main handoff for a new coding session. |
| **SESSION_HANDOFF.md** | repo root | This file — the chat recap. |

Two **Claude Docs** (on claude.ai, not in-repo; share via claude.ai **Share**, or **Export**):
- Presentation Script (team of 4): https://claude.ai/artifact/NX6Wz7XGQzVVMEzkUhPa24
- Core Concepts (build-from-scratch theory): https://claude.ai/artifact/1KwLBW3jw8NgW6g7DUiQyf
- System Architecture (v2, 7 blocks + master diagram): https://claude.ai/artifact/GAUiB23DsCXhbX2kN5XSiz

> These three links are private to the account that made them until explicitly shared.

---

## 2. What we did this session (chronological)

1. **How to start the project.** Backend = FastAPI, frontend = React/Vite. Run both (below).
2. **Fixed a real run bug.** `python app/main.py` fails with `ModuleNotFoundError: No module
   named 'app'`. Correct command: from `backend/`, **`venv\Scripts\python -m app.main`**
   (module invocation; `from app import config` needs the package on the path). The
   `PROJECT_STATUS_REPORT.md` run instruction for this is stale — worth fixing there.
3. **Explained the v1 ML pipeline** in depth and in plain terms: GAT (4-head attention + volumetric
   bypass + self-loop) → 128-d per-window embedding (mean+max pooled) → 2-layer LSTM over 20
   windows → linear+sigmoid → attack probability. Then the **LightGBM handoff**: only windows
   flagged as attacks (prob ≥ 0.5) go to LightGBM, which predicts the MITRE stage from the raw 21
   features of that window (not the compressed embedding).
4. **Built the presentation script** (Claude Doc) for an external demo with a team of 4:
   run-of-show, per-presenter sections, demo walkthrough, Q&A + numbers cheat sheet, pipeline diagram.
5. **Demo guidance.** Recommended demo file **`backend/data/raw/friday_plus_slice_mixed.csv`**
   (~78k rows, calm→attack story; slightly over the 60k cap so it shows the truncation warning).
   Pre-load a mock scenario from `src/data/mockScenarios.js` as a no-backend fallback.
6. **Strategy discussion vs Darktrace/Vectra.** Honest conclusion: don't try to out-breadth a
   commercial product. The defensible wedge = **transparency + kill-chain stage-order reasoning +
   calibrated next-stage forecasting, on open data** — an open, reproducible artifact the field lacks.
7. **Designed Sentinel v2** (the two theory/architecture Claude Docs + `SENTINEL_V2_CONTEXT.md`):
   streaming, incremental graph, per-deployment calibration, edge-level detection (E-GraphSAGE),
   temporal memory (TGN), kill-chain sequencer, calibrated forecaster.
8. **Resolved the hard design questions** (now baked into `SENTINEL_V2_CONTEXT.md` §8).
9. **Wrote `SENTINEL_V2_CONTEXT.md`** as the from-scratch build guide for a fresh session.

---

## 3. Key decisions & answers (the settled stuff)

- **Keep the 2-stage decoupling** (detector separate from stage classifier). The v1 finding —
  a binary-trained embedding can't do stage classification (macro-F1 ≈ 0.16, 0% on Credential
  Access) — is the project's research contribution. Don't collapse it.
- **Stage head stays a tree** (LightGBM default; benchmark **CatBoost** on rare stages). Trees
  give exact SHAP; transparency is the thesis. Don't switch to deep tabular.
- **Detector → edge-level (E-GraphSAGE):** classify flows (edges), not windows. Finer, better-labelled.
- **Temporal context → per-node memory (TGN), and it's MANDATORY, not optional.** It's what closes
  the "slow multi-stage attack split across the eviction window" loophole: **prune the raw edge,
  never the memory.** Until TGN is built, keep v1's window-LSTM as the temporal carrier.
- **Add a corroboration gate:** don't alert on a single suspicious edge; require the incident
  subgraph to accumulate enough consistent suspicious mass. Cuts single-edge false positives.
- **Per-deployment adaptation re-calibrates, never retrains:** re-center the feature-scaling
  bounds, the decision threshold, and the temperature scalar from a few hours of local benign
  traffic. Weights (GNN + tree) stay frozen. "Transfer the model, calibrate the context."
- **Data (honest):** no API gives real org/vendor data. Keep CIC-IDS for training + LODO; add one
  more public set (CTU-13 / UNSW-NB15) for generalisation; use **Zeek on a VM lab** for a real,
  legal, reproducible live stream (and modern encrypted traffic CIC lacks).
- **Scaling (honest):** a single-process Python prototype does thousands of flows/sec, not
  millions. Millions need horizontal sharding (IP-hash) + batching + sampling — a systems
  contribution, not a hand-wave.
- **Subgraph role:** the subgraph is evidence + the unit for staging + narrative/forecaster input.
  It is NOT re-fed to an LSTM to re-decide attack/benign.

---

## 4. How to run (verified this session)

Two terminals, from the repo root:

```powershell
# Terminal 1 — backend
cd backend
venv\Scripts\python -m app.main          # http://localhost:8000  (docs at /docs)

# Terminal 2 — frontend
npm run dev                               # http://localhost:5173
```

- Activate venv (optional convenience): `cd backend; venv\Scripts\Activate.ps1`.
- Tests: from `backend/`, `venv\Scripts\pytest tests/ -v`.

---

## 5. Open items / suggested next steps

- [ ] (Optional) Add a `CLAUDE.md` at repo root pointing a new session to `SENTINEL_V2_CONTEXT.md`
      so it auto-loads on startup. (Offered; not yet done.)
- [ ] Fix the stale run command in `PROJECT_STATUS_REPORT.md` (§15) to `python -m app.main`.
- [ ] Fill the `[Name]` placeholders in the presentation script; do a full dry run on the demo file.
- [ ] Share the three Claude Docs with the team of 4 (claude.ai → Share), or Export to send files.
- [ ] Begin v2 build at `SENTINEL_V2_CONTEXT.md` §10 phase 1 (E-GraphSAGE on static graphs).

---

## 6. How to resume in a new chat

Tell the new session: *"Read `SENTINEL_V2_CONTEXT.md` and `SESSION_HANDOFF.md` in the repo root
first."* Those two (plus `PROJECT_STATUS_REPORT.md` for v1 internals) reconstruct everything
discussed here. The guiding thesis to preserve: **transparency + stage-order reasoning +
calibrated forecasting on open data** — favour the interpretable option when in doubt.

What git carries vs. what it doesn't
Travels via git (already pushed): all code, all 3 .md docs, and the trained models (sentinel_deploy.pt, stage_classifier_lgbm.pkl) — so the app runs.

Does NOT travel (gitignored — rebuild/copy manually):

backend/venv/ → recreate
node_modules/ → npm install
backend/data/raw/*.csv (the big CIC-IDS datasets) → copy by hand (USB/cloud); they're hundreds of MB and not in git
.env, logs, caches

On the other laptop
1. Install prerequisites: Git, Python 3.12, Node.js 18+.

2. Clone and switch to your branch:
cd C:\Users\<you>\Desktop
git clone https://github.com/alphaaa10/Introspect-AI.git
cd Introspect-AI
git checkout batching-work
(It's HTTPS, so GitHub will ask you to sign in — use your GitHub account or a Personal Access Token.)

3. Rebuild the Python env:
cd backend
py -3.12 -m venv venv
venv\Scripts\pip install -r requirements.txt

4. Rebuild the frontend deps:
cd ..
npm install

5. Run it (two terminals, as before):
cd backend
venv\Scripts\python -m app.main      # backend :8000
npm run dev                          # frontend :5173
The backend starts fine with the checkpoints that came through git. You only need to copy the backend/data/raw/ CSVs if you want to train or run the big demo files — for a normal upload demo, the small backend/data/samples/mock_cicids.csv is in git.

Keeping the two laptops in sync afterward
On the laptop you just worked on (this one): you're already pushed, nothing to do.
Going forward, the loop is:
Before you start on either machine: git pull
After you finish: git add -A && git commit -m "..." && git push
If you make commits on both before syncing, git pull may ask you to merge — just resolve and push.
One caveat: your data/raw datasets live outside git by design (too big). If the other laptop needs them, copy that folder over once manually — after that, code and models stay in sync through git automatically.