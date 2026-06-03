<div align="center">

# 🛡️ Vulnify

### CVE‑to‑My‑Stack Translator — turn the daily CVE firehose into a short, prioritised, plain‑English action list

**CyberHack 2026 · Project 1**

*Paste the software you run → get the handful of vulnerabilities that actually affect you, ranked by real‑world exploitability, each with a trust score, a version‑range check, a recommended fix and links to NVD/MITRE.*

</div>

---

## 1. What it is

Every working day dozens of new CVEs are published. A small IT team cannot read them all, let alone work out which ones apply to the exact software versions they run. Vulnify solves that in two complementary surfaces:

1. **Stack Analyzer** — paste an asset list (informal names are fine: *"Office 365"*, *"Windows Server 2022"*). Vulnify normalises each to its official CPE, finds the CVEs that reference it, checks whether **your version** is in the affected range, and returns a **prioritised, plain‑English findings list**. Every finding carries CVSS, EPSS, a KEV flag, a **trust score**, a **version verdict**, a **recommended mitigation**, and **direct NVD/MITRE links**. Export to **CSV** or a one‑page **executive brief**.

2. **Nexus Dashboard** — a SOC‑style vulnerability‑intelligence console: live ingestion feed, an interactive **world threat map**, and fully filterable analytics (industry, vendor, country, severity, status, threat type, date).

Everything is computed from **real, offline feeds** — NVD CVE (FKIE mirror), CISA KEV, FIRST EPSS. **No live APIs are called at runtime**, in line with the hackathon's hard constraint.

---

## 2. Why this build stands out

| Theme | What we did |
|---|---|
| **Version‑aware matching** | We don't just say "OpenSSL is affected" — we check whether **your 3.0.7** falls inside the CVE's affected range (`>= 3.0.0, < 3.0.8`) and flag out‑of‑range hits as likely false positives. (The brief's headline stretch goal.) |
| **False‑positive control** | A **trust score (0–100)** and a **Confirmed / Review / False‑positive** status on every finding, so an admin separates the real hits from the noise at a glance. |
| **Honesty by design** | A **blind‑spots panel** shows exactly which assets we *couldn't* map — surfacing the project's classic "silent miss" instead of hiding it. |
| **Decision‑ready output** | One‑click **executive brief** (Markdown, printable to PDF) — the "patch today / schedule this cycle" memo a sysadmin attaches to a weekly report. |
| **Real product hygiene** | Pytest suite, CI, Docker Compose, caching, an offline demo‑data generator, clean install. |
| **Genuinely offline** | Map geography and all feeds are local; the whole app runs with the network unplugged. |

---

## 3. How it complies with the brief

| Brief requirement | Status | Where |
|---|---|---|
| Load & parse ≥1 feed (NVD/KEV/EPSS) | ✅ all **three** + CPE dictionary | `pipeline/loader.py` |
| Normalisation dictionary (15–20 names) | ✅ **35+** entries + fuzzy match | `backend/data/cpe_dictionary.json`, `normalizer.py` |
| Matching function filters CVEs to assets | ✅ CPE‑based, precision‑aware | `pipeline/matcher.py` |
| Rank by EPSS + KEV (KEV at top) | ✅ combined urgency score | `pipeline/ranker.py` |
| Structured output: CVE ID, asset, CVSS, EPSS, KEV, plain‑English risk | ✅ + trust, mitigation, links | `ranker.py`, CSV export |
| Runs against the Section 10 sample list | ✅ | `data/sample_asset_list.txt` |
| **Stretch:** one‑page summary brief | ✅ | `pipeline/brief.py`, "Executive brief" button |
| **Stretch:** combined CVSS+EPSS score | ✅ | `urgency_score()` |
| **Stretch:** version‑range matching | ✅ | `pipeline/version_utils.py` |
| **Stretch:** CLI accepting a file | ✅ `--csv/--brief/--json/--top` | `run_analysis.py` |

The six evaluation criteria — data pipeline, normalisation quality, matching accuracy, prioritisation logic, output clarity, explanation of limitations — are addressed in [`docs/JUDGE_QA.md`](docs/JUDGE_QA.md).

---

## 4. Quick start

> Run the commands **one line at a time**. `&&` chaining doesn't work in older Windows PowerShell. On Windows use `python`; on macOS/Linux use `python3`.

### Windows (PowerShell)

```powershell
# 1) Get the data (one-time). No network? Generate a synthetic offline set:
python scripts\make_demo_data.py
#    …or fetch real feeds (needs Git Bash / WSL for the .sh script).

# 2) Backend
cd backend
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
python app.py                      # API → http://127.0.0.1:5001

# 3) Frontend (new terminal, from the project root)
cd frontend
npm install
npm run dev                        # UI → http://localhost:5173
```

### macOS / Linux

```bash
# 1) Data — real feeds, or a synthetic offline set:
chmod +x scripts/download_data.sh
./scripts/download_data.sh         # or: python3 scripts/make_demo_data.py

# 2) Backend
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py                      # API → http://127.0.0.1:5001

# 3) Frontend (new terminal)
cd frontend
npm install
npm run dev                        # UI → http://localhost:5173
```

Then open **http://localhost:5173**. macOS/Linux can run both servers at once with `./start.sh`.

> **Note:** the backend root `http://127.0.0.1:5001/` is the **API**, not the UI — open it and you'll see a status page, which is expected. The dashboard is on **:5173**.

### Single port (no second terminal)

Build the frontend once, then the backend serves the whole app on **one** port:

```bash
cd frontend
npm install
npm run build          # creates frontend/dist
cd ../backend
python app.py          # Windows: python app.py
```

Now open **http://127.0.0.1:5001** — the full UI is served right there (the API is on the same origin, so there's no proxy or CORS to worry about).

### Docker (one command)

```bash
python3 scripts/make_demo_data.py   # or ./scripts/download_data.sh
docker compose up --build           # UI → http://localhost:8080
```

### CLI (great for a judge fly‑by)

Activate the venv first — macOS/Linux: `source backend/.venv/bin/activate` · Windows: `backend\.venv\Scripts\activate`. Then:

```bash
python run_analysis.py data/sample_asset_list.txt              # ranked table
python run_analysis.py data/sample_asset_list.txt --csv report.csv --brief brief.md
python run_analysis.py data/sample_asset_list.txt --hide-fp --top 15
```

---

## 5. Workflow (text diagram)

```
                          ┌──────────────────────────────────────────────┐
                          │              OFFLINE DATA FEEDS                │
                          │  NVD CVE (FKIE)   CISA KEV   FIRST EPSS   CPE  │
                          └───────┬───────────────┬──────────┬────────┬───┘
                                  │               │          │        │
  ┌─────────────┐                 │               │          │        │
  │  Asset list │                 ▼               │          │        ▼
  │ "OpenSSL    │        ┌──────────────────┐     │          │   ┌──────────────────┐
  │  3.0.7"     │───────▶│  1. NORMALISE    │◀────┼──────────┼───│ cpe_dictionary   │
  │ (text/file)│        │  name → CPE      │     │          │   │ + rapidfuzz fuzzy │
  └─────────────┘        │  vendor:product  │     │          │   └──────────────────┘
                         └────────┬─────────┘     │          │
                                  │ normalised    │          │
                                  ▼               │          │
                         ┌──────────────────┐     │          │
                         │  2. MATCH        │◀────┘          │   filters CVEs whose
                         │  CPE in NVD      │  NVD configs   │   cpeMatch references
                         │  configurations  │                │   the asset's product
                         └────────┬─────────┘                │
                                  │ candidate CVEs            │
                                  ▼                           │
                         ┌──────────────────┐                 │
                         │ 3. VERSION CHECK │  is 3.0.7 inside │
                         │  range logic     │  [3.0.0,3.0.8)?  │
                         │  in / out / all  │                  │
                         └────────┬─────────┘                  │
                                  ▼                            │
                         ┌──────────────────┐  KEV flag  ◀─────┤
                         │ 4. RANK + ENRICH │  EPSS prob ◀─────┤
                         │  urgency score   │                  │
                         │  trust score     │  (CISA KEV,      │
                         │  status, fix,    │   FIRST EPSS)    │
                         │  risk summary    │                  │
                         └────────┬─────────┘                  │
                                  │                            │
            ┌─────────────────────┼──────────────────────┐     │
            ▼                     ▼                      ▼     ▼
   ┌────────────────┐   ┌──────────────────┐   ┌──────────────────────────┐
   │  Findings list │   │ Executive brief  │   │  NEXUS record index       │
   │  + CSV export  │   │ (Markdown / PDF) │   │  filter + aggregate per   │
   │  (Analyzer UI) │   │                  │   │  request → dashboard + map│
   └────────────────┘   └──────────────────┘   └──────────────────────────┘
            │                     │                          │
            └─────────────────────┴──────────────────────────┘
                                  ▼
                    Flask REST API  →  React UI  /  CLI
```

**In one line:** `normalise → match by CPE → check version range → rank by KEV+EPSS+CVSS → enrich with trust + plain‑English fix → present`.

---

## 6. Features

### Stack Analyzer
| Feature | Description |
|---|---|
| Prioritised findings | Ranked CVE cards with KPI tiles, filter chips and search |
| Fuzzy normalisation | Maps informal names ("Office 365") to CPE via rapidfuzz |
| **Version‑range check** | Flags whether *your* version is inside/outside the affected range |
| Trust score | 0–100 confidence the finding genuinely applies (CPE precision + normalisation quality + version evidence + KEV/CVSS/EPSS) |
| "Why this matched" | Each card shows the matched CPE, precision and version verdict — full transparency |
| Blind‑spots panel | Lists assets that could **not** be mapped (the silent‑miss risk, made visible) |
| Risk summary + mitigation | Plain‑English impact and recommended remediation (CISA required actions when available) |
| Documentation links | Direct NVD + MITRE + vendor‑advisory links per finding |
| **Executive brief** | One‑page Markdown brief: patch‑today / schedule / coverage / limitations — copy, download, or print to PDF |
| CSV export | Full report incl. version status and affected range |

### Nexus Dashboard
| Page | Description |
|---|---|
| Overview | Headline KPIs, severity donut, risk gauges, global threat map, top‑urgency table |
| Live feed | Real‑time replay of NVD disclosures + progressive CISA KEV confirmations with synced processed/queue/confirmed counters |
| Threat analysis | Severity, weakness categories, disclosure timeline, EPSS likelihood |
| Geographic | Interactive world choropleth, ranked countries, per‑country weakness matrix, vendor‑origin table |
| Industries | Vulnerabilities mapped to Healthcare, Finance, Retail, Government, Telecom, Manufacturing… |
| Org sectors | Academic / social‑org / small‑business / enterprise breakdown |
| Vendors | Most‑affected and most‑actively‑exploited (KEV) vendors |
| Confirmed exploits | Filterable CISA KEV table |

### Cross‑cutting
Hover‑expand sidebar · global filters that re‑compute every chart/map instantly · curated industry & sector taxonomies · offline vector world map (zoom/pan/hover) · gradient charts, donut with centred total, radial risk gauges.

---

## 7. Project structure

```
Vulnify/
├── backend/
│   ├── app.py                      # Flask REST API (analyze, brief, dashboard, nexus, stream)
│   ├── Dockerfile                  # gunicorn-served API image
│   ├── requirements.txt            # runtime deps
│   ├── requirements-dev.txt        # + pytest
│   ├── pipeline/
│   │   ├── loader.py               # load+cache NVD/KEV/EPSS; CPE/CVSS/CWE/version extraction
│   │   ├── normalizer.py           # asset name → CPE (exact + rapidfuzz)
│   │   ├── version_utils.py        # version parsing + affected-range logic  ★ new
│   │   ├── matcher.py              # CPE-based CVE matching (precision + version verdict)
│   │   ├── ranker.py               # urgency + trust + status + risk summary + mitigation
│   │   ├── brief.py                # one-page executive brief generator        ★ new
│   │   ├── analytics.py            # global dashboard analytics
│   │   ├── nexus.py                # filterable record index + live-feed replay
│   │   ├── service.py              # orchestration / API-facing functions
│   │   └── config.py               # paths, weights, thresholds
│   ├── data/                       # curated maps (committed)
│   │   ├── cpe_dictionary.json     # informal name → CPE (normalisation)
│   │   ├── vendor_countries.json   # vendor → HQ country
│   │   ├── vendor_locations.json   # vendor → city/region/country
│   │   ├── sector_taxonomy.json    # vendor/product → org sector
│   │   ├── industry_taxonomy.json  # vendor/product → industry
│   │   └── cwe_categories.json     # CWE id → weakness label
│   └── tests/                      # pytest suite (offline, fixture-based)     ★ new
│       ├── conftest.py
│       ├── test_version_utils.py
│       └── test_pipeline.py
├── frontend/                       # React 19 + Vite + Recharts + react-simple-maps
│   ├── Dockerfile                  # build + nginx serve                        ★ new
│   ├── nginx.conf                  # SPA + /api proxy                           ★ new
│   ├── .npmrc                      # legacy-peer-deps so install just works     ★ new
│   ├── public/world-110m.json      # offline world topojson for the map
│   └── src/
│       ├── api.ts                  # typed API client
│       ├── App.tsx                 # shell, tabs, filter wiring
│       └── components/
│           ├── Analyzer.tsx        # findings, coverage panel, version chips    ★ enhanced
│           ├── BriefModal.tsx      # executive-brief viewer + print             ★ new
│           ├── Nexus.tsx           # multi-page dashboard
│           ├── WorldMap.tsx        # offline choropleth
│           ├── Sidebar.tsx / FilterBar.tsx
│           └── hooks/useSmoothNumber.ts
├── data/                           # downloaded/generated feeds (gitignored)
│   └── sample_asset_list.txt       # Section 10 sample (committed)
├── docs/
│   ├── PITCH.md                    # 5-minute jury script
│   ├── JUDGE_QA.md                 # 60+ judge Q&A                              ★ new
│   ├── ARCHITECTURE.md
│   ├── TECH_STACK.md
│   └── DATA_SOURCES.md
├── scripts/
│   ├── download_data.sh            # fetch real NVD/KEV/EPSS feeds
│   └── make_demo_data.py           # synthetic offline dataset (no network)     ★ new
├── docker-compose.yml              # one-command full stack                     ★ new
├── .github/workflows/ci.yml        # backend tests + frontend build             ★ new
├── run_analysis.py                 # CLI (csv/brief/json/top/year flags)        ★ enhanced
└── start.sh                        # run backend + frontend together
```

---

## 8. Scoring, in plain terms

```
urgency_score = (1000 if in CISA KEV) + EPSS×100 + CVSS×10
                → KEV always floats to the top, then highest exploit probability.
                → out-of-range findings are demoted ×0.4 (kept, not hidden).

trust_score   = CPE precision (exact 45 / wildcard 18)
              + normalisation quality (exact 30 / fuzzy up to ~25)
              + version evidence (in-range +12 / all-versions +4 / out-of-range −40)
              + signal bonuses (CVSS +10, EPSS +5, KEV +10)        → clamped 0–100

status        = out-of-range → "false positive"   (version evidence wins)
              | trust ≥ 75    → "confirmed"
              | trust ≥ 50    → "review"
              | else          → "false positive"
```

---

## 9. API reference

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Data‑feed status (KEV/EPSS/CVE loaded) |
| POST | `/api/analyze` | Analyse an asset list → ranked findings + summary |
| GET | `/api/analyze/sample` | Analyse the Section 10 sample list |
| POST | `/api/analyze/export` | CSV download of the full report |
| POST | `/api/analyze/brief` | One‑page Markdown brief (`?format=md` to download) |
| GET | `/api/dashboard` | Global analytics |
| GET | `/api/nexus` | Filterable dashboard data (query params) |
| GET | `/api/nexus/filters` | Distinct filter options |
| GET | `/api/nexus/stream` | One tick of the live‑ingestion replay |

---

## 10. Testing

```bash
cd backend && source .venv/bin/activate
pip install -r requirements-dev.txt
python -m pytest tests/ -q
```

Tests are **fully offline** (in‑memory synthetic feeds) and cover version parsing/range logic, normalisation, CPE matching, KEV‑first ranking, the required output columns, and brief generation. CI runs them plus a frontend type‑check/build on every push.

---

## 11. Honest limitations (we say these to judges)

1. **Silent misses** — a wrong name→CPE mapping means a CVE simply never appears. We mitigate with fuzzy matching and **surface every unmatched asset** in the blind‑spots panel.
2. **EPSS is predictive** — a low score means exploitation isn't widespread *yet*, not that you're safe.
3. **KEV is confirmed exploitation** — absence isn't proof a CVE is unexploited, only that CISA hasn't confirmed it.
4. **Version matching is best‑effort** — messy version strings ("22H2", "Current") can't always be compared; we then mark a finding *unconfirmed* and never hide it.
5. **Country/industry/sector** are heuristics over vendor & product names (and vendor HQ), not fields inside the CVE — and we label them as such.
6. **Trust score** is a triage aid, not a guarantee.

---

## 12. Roadmap to a company‑grade product

Authenticated multi‑tenant workspaces · scheduled re‑scans with email/Slack digests · asset import from CMDB/Intune/Nessus · SBOM (CycloneDX) ingestion · ticketing (Jira/ServiceNow) push · a learning normalisation layer that improves the dictionary from analyst corrections · audit log & RBAC.

---

## 13. Documentation

- [`docs/PITCH.md`](docs/PITCH.md) — 5‑minute jury script and demo flow
- [`docs/JUDGE_QA.md`](docs/JUDGE_QA.md) — 60+ anticipated judge questions with answers
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) — component design and data flow
- [`docs/TECH_STACK.md`](docs/TECH_STACK.md) — one‑page stack summary
- [`docs/DATA_SOURCES.md`](docs/DATA_SOURCES.md) — every URL, field and licence

---

## 14. Licence & data attribution

Hackathon / educational use. CVE data from **NIST/NVD** (via the Fraunhofer **FKIE** community reconstruction); **KEV** from **CISA**; **EPSS** from **FIRST**. All sources are public OSINT and used offline.
