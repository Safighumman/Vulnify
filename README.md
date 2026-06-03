<div align="center">

# Vulnify

### CVE-to-My-Stack Translator

Turn the daily CVE firehose into a short, prioritised, plain-English action list.

**CyberHack 2026 / Project 1**

Paste the software you run and get back the handful of vulnerabilities that actually affect you, ranked by real-world exploitability, each with a trust score, a version-range check, a recommended fix, and links to NVD and MITRE.

</div>

---

## 1. What it is

Every working day dozens of new CVEs are published. A small IT team cannot read them all, let alone work out which ones apply to the exact software versions they run. Vulnify solves that in two complementary surfaces:

1. **Stack Analyzer.** Paste an asset list (informal names are fine, for example "Office 365" or "Windows Server 2022"). Vulnify normalises each name to its official CPE, finds the CVEs that reference it, checks whether your version is in the affected range, and returns a prioritised, plain-English findings list. Every finding carries CVSS, EPSS, a KEV flag, a trust score, a version verdict, a recommended mitigation, and direct NVD and MITRE links. Export to CSV or to a one-page executive brief.

2. **Nexus Dashboard.** A SOC-style vulnerability-intelligence console: a live ingestion feed, an interactive world threat map, and fully filterable analytics by industry, vendor, country, severity, status, threat type, and date.

Everything is computed from real, offline feeds: NVD CVE (FKIE mirror), CISA KEV, and FIRST EPSS. No live APIs are called at runtime, in line with the hackathon's hard constraint.

---

## 2. Why this build stands out

| Theme | What we did |
|---|---|
| Version-aware matching | We do not just say "OpenSSL is affected". We check whether your 3.0.7 falls inside the CVE's affected range (`>= 3.0.0, < 3.0.8`) and flag out-of-range hits as likely false positives. |
| False-positive control | A trust score (0 to 100) and a Confirmed / Review / False-positive status on every finding, so an admin separates the real hits from the noise at a glance. |
| Honesty by design | A blind-spots panel shows exactly which assets we could not map, surfacing the project's classic silent-miss risk instead of hiding it. |
| Decision-ready output | A one-click executive brief (Markdown, printable to PDF): the patch-today and schedule-this-cycle memo a sysadmin attaches to a weekly report. |
| Real product hygiene | A pytest suite, CI, Docker Compose, caching, an offline demo-data generator, and a clean install. |
| Genuinely offline | Map geography and all feeds are local, so the whole app runs with the network unplugged. |

---

## 3. How it complies with the brief

| Brief requirement | Status | Where |
|---|---|---|
| Load and parse at least one feed (NVD, KEV, EPSS) | All three, plus the CPE dictionary | `pipeline/loader.py` |
| Normalisation dictionary (15 to 20 names) | 35+ entries plus fuzzy match | `backend/data/cpe_dictionary.json`, `normalizer.py` |
| Matching function filters CVEs to assets | CPE-based, precision-aware | `pipeline/matcher.py` |
| Rank by EPSS and KEV (KEV at top) | Combined urgency score | `pipeline/ranker.py` |
| Structured output: CVE ID, asset, CVSS, EPSS, KEV, plain-English risk | Plus trust, mitigation, links | `ranker.py`, CSV export |
| Runs against the Section 10 sample list | Yes | `data/sample_asset_list.txt` |
| Stretch: one-page summary brief | Yes | `pipeline/brief.py`, "Executive brief" button |
| Stretch: combined CVSS and EPSS score | Yes | `urgency_score()` |
| Stretch: version-range matching | Yes | `pipeline/version_utils.py` |
| Stretch: CLI accepting a file | Yes (`--csv/--brief/--json/--top`) | `run_analysis.py` |

The six evaluation criteria (data pipeline, normalisation quality, matching accuracy, prioritisation logic, output clarity, explanation of limitations) are addressed in [`docs/JUDGE_QA.md`](docs/JUDGE_QA.md).

---

## 4. Quick start

> Run the commands one line at a time. The `&&` separator does not work in older Windows PowerShell. On Windows use `python`; on macOS and Linux use `python3`.

### Windows (PowerShell)

To avoid the "running scripts is disabled" error, call the virtual environment's Python directly instead of activating it.

```powershell
# 1) Get the data (one-time). No network? Generate a synthetic offline set:
python scripts\make_demo_data.py

# 2) Backend
cd backend
python -m venv .venv
.venv\Scripts\python.exe -m pip install -r requirements.txt
.venv\Scripts\python.exe app.py        # API on http://127.0.0.1:5001

# 3) Frontend (new terminal, from the project root)
cd frontend
npm install
npm run dev                            # UI on http://localhost:5173
```

If you prefer to activate the venv, first allow it for the current window only:
`Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then `.venv\Scripts\Activate.ps1`.

### macOS and Linux

```bash
# 1) Data: real feeds, or a synthetic offline set
chmod +x scripts/download_data.sh
./scripts/download_data.sh             # or: python3 scripts/make_demo_data.py

# 2) Backend
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
python app.py                          # API on http://127.0.0.1:5001

# 3) Frontend (new terminal)
cd frontend
npm install
npm run dev                            # UI on http://localhost:5173
```

Then open **http://localhost:5173**. On macOS and Linux you can run both servers at once with `./start.sh`; on Windows use `start.ps1` (see below).

> The backend root `http://127.0.0.1:5001/` is the API, not the UI. Opening it shows a status page, which is expected. The dashboard is on port 5173.

### Single port (no second terminal)

Build the frontend once, then the backend serves the whole app on one port.

```
cd frontend
npm install
npm run build
cd ..\backend
python app.py
```

Now open **http://127.0.0.1:5001**. The full UI is served there, and the API is on the same origin, so there is no proxy or CORS to worry about.

### Windows one-command launcher

```
powershell -ExecutionPolicy Bypass -File .\start.ps1
```

### Docker

```bash
python3 scripts/make_demo_data.py      # or ./scripts/download_data.sh
docker compose up --build              # UI on http://localhost:8080
```

### CLI

Activate the venv first (macOS and Linux: `source backend/.venv/bin/activate`; Windows: use `backend\.venv\Scripts\python.exe`). Then:

```bash
python run_analysis.py data/sample_asset_list.txt
python run_analysis.py data/sample_asset_list.txt --csv report.csv --brief brief.md
python run_analysis.py data/sample_asset_list.txt --hide-fp --top 15
```

---

## 5. Workflow (text diagram)

```
                          +------------------------------------------------+
                          |              OFFLINE DATA FEEDS                |
                          |  NVD CVE (FKIE)   CISA KEV   FIRST EPSS   CPE   |
                          +----+--------------+-----------+-----------+-----+
                               |              |           |           |
  +-------------+              |              |           |           |
  | Asset list  |              v              |           |           v
  | "OpenSSL    |       +---------------+     |           |     +-----------------+
  | 3.0.7"      |------>| 1. NORMALISE  |<----+-----------+-----| cpe_dictionary  |
  | (text/file) |       | name -> CPE   |     |           |     | + rapidfuzz     |
  +-------------+       | vendor:product|     |           |     +-----------------+
                        +-------+-------+     |           |
                                | normalised  |           |
                                v             |           |
                        +---------------+     |           |   filters CVEs whose
                        | 2. MATCH      |<----+           |   cpeMatch references
                        | CPE in NVD    |  NVD configs    |   the asset's product
                        | configurations|                 |
                        +-------+-------+                  |
                                | candidate CVEs           |
                                v                          |
                        +----------------+   is 3.0.7 in   |
                        | 3. VERSION     |   [3.0.0,3.0.8)? |
                        | CHECK in/out   |                 |
                        +-------+--------+                 |
                                v                          |
                        +----------------+  KEV flag  <----+
                        | 4. RANK +      |  EPSS prob <----+
                        | ENRICH         |                 |
                        | urgency, trust,|  (CISA KEV,     |
                        | status, fix,   |   FIRST EPSS)   |
                        | risk summary   |                 |
                        +-------+--------+                 |
                                |                          |
            +-------------------+------------------+        |
            v                   v                  v        v
   +----------------+  +-----------------+  +--------------------------+
   | Findings list  |  | Executive brief |  | NEXUS record index       |
   | + CSV export   |  | (Markdown/PDF)  |  | filter + aggregate per   |
   | (Analyzer UI)  |  |                 |  | request -> dashboard, map|
   +----------------+  +-----------------+  +--------------------------+
            |                   |                       |
            +-------------------+-----------------------+
                                v
                   Flask REST API -> React UI / CLI
```

In one line: normalise, match by CPE, check the version range, rank by KEV then EPSS then CVSS, enrich with a trust score and a plain-English fix, then present.

---

## 6. Features

### Stack Analyzer
| Feature | Description |
|---|---|
| Prioritised findings | Ranked CVE cards with KPI tiles, filter chips, and search |
| Fuzzy normalisation | Maps informal names ("Office 365") to CPE via rapidfuzz |
| Version-range check | Flags whether your version is inside or outside the affected range |
| Trust score | 0 to 100 confidence the finding genuinely applies (CPE precision, normalisation quality, version evidence, KEV/CVSS/EPSS) |
| Why this matched | Each card shows the matched CPE, precision, and version verdict |
| Blind-spots panel | Lists assets that could not be mapped (the silent-miss risk, made visible) |
| Risk summary and mitigation | Plain-English impact and recommended remediation (CISA required actions when available) |
| Documentation links | NVD, MITRE, and vendor-advisory links per finding |
| Executive brief | One-page Markdown brief: patch-today, schedule, coverage, limitations. Copy, download, or print to PDF |
| CSV export | Full report including version status and affected range |

### Nexus Dashboard
| Page | Description |
|---|---|
| Overview | Headline KPIs, severity donut, risk gauges, global threat map, top-urgency table |
| Live feed | Real-time replay of NVD disclosures and progressive CISA KEV confirmations with synced processed, queue, and confirmed counters |
| Threat analysis | Severity, weakness categories, disclosure timeline, EPSS likelihood |
| Geographic | Interactive world choropleth, ranked countries, per-country weakness matrix, vendor-origin table |
| Industries | Vulnerabilities mapped to Healthcare, Finance, Retail, Government, Telecom, Manufacturing, and more |
| Org sectors | Academic, social-org, small-business, and enterprise breakdown |
| Vendors | Most-affected and most-actively-exploited (KEV) vendors |
| Confirmed exploits | Filterable CISA KEV table |

### Cross-cutting
Hover-expand sidebar, global filters that re-compute every chart and map instantly, curated industry and sector taxonomies, an offline vector world map (zoom, pan, hover), gradient charts, a donut with a centred total, and radial risk gauges.

---

## 7. Project structure

```
Vulnify/
  backend/
    app.py                      Flask REST API (analyze, brief, dashboard, nexus, stream) + serves built UI
    Dockerfile                  gunicorn-served API image
    requirements.txt            runtime deps
    requirements-dev.txt        runtime deps plus pytest
    pipeline/
      loader.py                 load and cache NVD/KEV/EPSS; CPE/CVSS/CWE/version extraction
      normalizer.py             asset name to CPE (exact plus rapidfuzz)
      version_utils.py          version parsing and affected-range logic
      matcher.py                CPE-based CVE matching (precision plus version verdict)
      ranker.py                 urgency, trust, status, risk summary, mitigation
      brief.py                  one-page executive brief generator
      analytics.py              global dashboard analytics
      nexus.py                  filterable record index plus live-feed replay
      service.py                orchestration / API-facing functions
      config.py                 paths, weights, thresholds
    data/                       curated maps (committed)
      cpe_dictionary.json       informal name to CPE (normalisation)
      vendor_countries.json     vendor to HQ country
      vendor_locations.json     vendor to city/region/country
      sector_taxonomy.json      vendor/product to org sector
      industry_taxonomy.json    vendor/product to industry
      cwe_categories.json       CWE id to weakness label
    tests/                      pytest suite (offline, fixture-based)
      conftest.py
      test_version_utils.py
      test_pipeline.py
  frontend/                     React 19 + Vite + Recharts + react-simple-maps
    Dockerfile                  build plus nginx serve
    nginx.conf                  SPA plus /api proxy
    .npmrc                      legacy-peer-deps so install works on React 19
    public/world-110m.json      offline world topojson for the map
    src/
      api.ts                    typed API client
      App.tsx                   shell, tabs, filter wiring
      components/
        Analyzer.tsx            findings, coverage panel, version chips
        BriefModal.tsx          executive-brief viewer plus print
        Nexus.tsx               multi-page dashboard
        WorldMap.tsx            offline choropleth
        Sidebar.tsx, FilterBar.tsx
        hooks/useSmoothNumber.ts
  data/                         downloaded or generated feeds (gitignored)
    sample_asset_list.txt       Section 10 sample (committed)
  docs/
    PITCH.md                    5-minute jury script
    JUDGE_QA.md                 60+ judge Q&A
    ARCHITECTURE.md
    TECH_STACK.md
    DATA_SOURCES.md
  scripts/
    download_data.sh            fetch real NVD/KEV/EPSS feeds
    make_demo_data.py           synthetic offline dataset (no network)
  docker-compose.yml            one-command full stack
  .github/workflows/ci.yml      backend tests plus frontend build
  run_analysis.py               CLI (csv/brief/json/top/year flags)
  start.sh                      run backend and frontend together (macOS/Linux)
  start.ps1                     run backend and frontend together (Windows)
```

---

## 8. Scoring, in plain terms

```
urgency_score = (1000 if in CISA KEV) + EPSS x 100 + CVSS x 10
                KEV always floats to the top, then highest exploit probability.
                Out-of-range findings are demoted x0.4 (kept, not hidden).

trust_score   = CPE precision (exact 45 / wildcard 18)
              + normalisation quality (exact 30 / fuzzy up to about 25)
              + version evidence (in-range +12 / all-versions +4 / out-of-range -40)
              + signal bonuses (CVSS +10, EPSS +5, KEV +10), clamped 0 to 100

status        = out-of-range  -> "false positive"  (version evidence wins)
              | trust >= 75    -> "confirmed"
              | trust >= 50    -> "review"
              | otherwise      -> "false positive"
```

---

## 9. API reference

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/health` | Data-feed status (KEV/EPSS/CVE loaded) |
| POST | `/api/analyze` | Analyse an asset list, returns ranked findings and a summary |
| GET | `/api/analyze/sample` | Analyse the Section 10 sample list |
| POST | `/api/analyze/export` | CSV download of the full report |
| POST | `/api/analyze/brief` | One-page Markdown brief (`?format=md` to download) |
| GET | `/api/dashboard` | Global analytics |
| GET | `/api/nexus` | Filterable dashboard data (query params) |
| GET | `/api/nexus/filters` | Distinct filter options |
| GET | `/api/nexus/stream` | One tick of the live-ingestion replay |

---

## 10. Testing

```bash
cd backend
source .venv/bin/activate        # Windows: use .venv\Scripts\python.exe instead
pip install -r requirements-dev.txt
python -m pytest tests/ -q
```

Tests are fully offline (in-memory synthetic feeds) and cover version parsing and range logic, normalisation, CPE matching, KEV-first ranking, the required output columns, and brief generation. CI runs them plus a frontend type-check and build on every push.

---

## 11. Honest limitations

1. Silent misses: a wrong name-to-CPE mapping means a CVE never appears. We mitigate with fuzzy matching and surface every unmatched asset in the blind-spots panel.
2. EPSS is predictive: a low score means exploitation is not widespread yet, not that you are safe.
3. KEV is confirmed exploitation: absence is not proof a CVE is unexploited, only that CISA has not confirmed it.
4. Version matching is best-effort: messy version strings ("22H2", "Current") cannot always be compared, so we mark a finding unconfirmed rather than hide it.
5. Country, industry, and sector are heuristics over vendor and product names (and vendor HQ), not fields inside the CVE, and we label them as such.
6. Trust score is a triage aid, not a guarantee.

---

## 12. Roadmap to a company-grade product

Authenticated multi-tenant workspaces, scheduled re-scans with email or Slack digests, asset import from CMDB, Intune, or Nessus, SBOM (CycloneDX) ingestion, ticketing push to Jira or ServiceNow, a learning normalisation layer that improves the dictionary from analyst corrections, and an audit log with RBAC.

---

## 13. Documentation

- [`docs/PITCH.md`](docs/PITCH.md): 5-minute jury script and demo flow
- [`docs/JUDGE_QA.md`](docs/JUDGE_QA.md): 60+ anticipated judge questions with answers
- [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md): component design and data flow
- [`docs/TECH_STACK.md`](docs/TECH_STACK.md): one-page stack summary
- [`docs/DATA_SOURCES.md`](docs/DATA_SOURCES.md): every URL, field, and licence

---

## 14. Licence and data attribution

Hackathon and educational use. CVE data from NIST/NVD (via the Fraunhofer FKIE community reconstruction); KEV from CISA; EPSS from FIRST. All sources are public OSINT and used offline.
