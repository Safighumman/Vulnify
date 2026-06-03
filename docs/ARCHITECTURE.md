# Vulnify - System Architecture

## High-level flow

```mermaid
flowchart LR
    subgraph inputs [User Input]
        A[Asset list text/file]
    end

    subgraph feeds [Offline Data Feeds]
        NVD[NVD CVE JSON]
        KEV[CISA KEV]
        EPSS[EPSS CSV]
        CPE[cpe_dictionary.json]
    end

    subgraph pipeline [Python Pipeline]
        N[Normalise assets to CPE]
        M[Match CVEs by CPE]
        V[Version-range check]
        R[Rank + trust score + mitigation]
        B[One-page brief]
        NX[Nexus record index + query/filters]
    end

    subgraph outputs [Outputs]
        API[Flask REST API]
        UI[React Nexus dashboard + analyzer]
        MAP[Offline world map topojson]
        CLI[run_analysis.py]
        CSV[CSV / Markdown brief]
    end

    A --> N
    CPE --> N
    N --> M
    NVD --> M
    M --> V
    V --> R
    KEV --> R
    EPSS --> R
    R --> B
    R --> API
    B --> CSV
    NVD --> NX
    KEV --> NX
    EPSS --> NX
    NX --> API
    API --> UI
    MAP --> UI
    API --> CLI
```

## Components

### 1. Normaliser (`pipeline/normalizer.py`)

- Parses lines: `Product | Version`
- Exact then fuzzy match against `cpe_dictionary.json`
- Outputs vendor + product slugs for CPE substring matching

**Hardest problem (per brief):** informal names ≠ CPE. Wrong map = silent miss.

### 2. Matcher (`pipeline/matcher.py`)

- Scans NVD configuration `cpeMatch` **objects** (criteria + version bounds)
- Keeps CVE if `:vendor:product:` appears (exact) or vendor+fuzzy-product appears (wildcard)
- De-duplicates per `(cve_id, vendor, product)`; records the matched CPE as evidence

### 2b. Version check (`pipeline/version_utils.py`)

- Parses the user's version and NVD's `versionStartIncluding/Excluding`, `versionEndIncluding/Excluding`, and the explicit CPE version field
- Per-match verdict: `in_range` / `out_of_range` / `all_versions` / `version_unknown`
- `aggregate_verdict` combines multiple rows with a precedence rule: a single in-range row beats any number of out-of-range rows; unparseable versions never become out-of-range (fail safe)

### 3. Ranker (`pipeline/ranker.py`)

```
urgency_score = (1000 if KEV) + epss×100 + cvss×10      (×0.4 if version out_of_range)
```

- Sort descending
- Template-based plain-English `risk_summary` (now includes the version verdict and affected range)
- Computes a **trust score** and **status** (confirmed / review / false positive), **mitigation** text, and **NVD/MITRE links**.

```
trust = CPE precision (exact 45 / wildcard 18)
      + normalisation quality (exact 30 / fuzzy ≤25)
      + version evidence (in_range +12 / all_versions +4 / out_of_range -40)
      + signal bonuses (CVSS +10, EPSS +5, KEV +10)   → clamped 0-100
status: out_of_range → false_positive; else trust ≥75 confirmed / ≥50 review / else false_positive
```

### 3b. Brief (`pipeline/brief.py`)

- Renders a one-page Markdown brief from an analysis result: executive summary, patch-today, schedule-this-cycle, coverage/blind-spots, how-to-read and honest limitations
- Served at `POST /api/analyze/brief` and written by the CLI `--brief` flag

### 4. Analytics (`pipeline/analytics.py`)

- One pass over full CVE year file (cached after first load)
- Aggregates: severity buckets, monthly timeline, top vendors, vendor-country counts

### 5. Nexus engine (`pipeline/nexus.py`) - the dashboard brain

- **Record index:** one pass builds a flat list of per-CVE records, each tagged with vendor, product, country, city/region, **org sector**, **industry**, severity, CVSS, EPSS, threat type (CWE category), KEV flag, status and month. Built once, cached.
- **`query(filters)`:** filters the index (industry, org type, vendor, country, severity, status, threat type, date range, search) and aggregates everything the dashboard needs - summary KPIs, severity, weakness categories, industry split, by-country, vendors, KEV-by-vendor, EPSS buckets, CVSS histogram, timeline, org sectors, country matrix, locations, top threats and the confirmed feed.
- **`filter_options()`:** distinct industries, countries, vendors, threat types, statuses and the date range for the filter bar.
- **Live stream replay:** replays real NVD publications from the last 21 days; rate = peak hourly publications / 3600. Confirmed CISA KEV records are revealed progressively so the processed / queue / confirmed counters stay internally consistent.
- **Classification:** `industry_taxonomy.json` (Healthcare, Finance, Retail, Government, Telecom, Manufacturing, ...) and `sector_taxonomy.json` (academic, social org, SMB, enterprise); vendor geography from `vendor_locations.json` / `vendor_countries.json`.

### 6. Flask API (`backend/app.py`)

- Stateless; all data in memory
- CORS enabled for Vite dev proxy
- Nexus endpoints accept filter query params and reuse the cached record index

### 7. React frontend

- **Hover-expand sidebar** (`Sidebar.tsx`) switches between dedicated pages (one section per page)
- **FilterBar** (`FilterBar.tsx`) drives global filters; changes refetch `/api/nexus` with query params
- **Nexus** (`Nexus.tsx`) renders one page at a time: Overview, Live feed, Threat analysis, Geographic, Industries, Org sectors, Vendors, Confirmed exploits
- **WorldMap** (`WorldMap.tsx`) offline vector choropleth (react-simple-maps + bundled `public/world-110m.json`) with zoom/pan/hover
- **Analyzer** (`Analyzer.tsx`) findings cards with trust meter, **version chips**, "why this matched" evidence, risk summary, mitigation and CVE links; an **asset-coverage / blind-spots panel**; and an **executive-brief modal** (`BriefModal.tsx`) that prints to PDF
- Visuals: severity **donut** with centered total, **radial risk gauges**, gradient bars

## Tech stack summary

| Layer | Technology |
|-------|------------|
| Language | Python 3.10+, TypeScript |
| API | Flask 3 |
| UI | React 19, Vite, Recharts, react-simple-maps |
| Matching | rapidfuzz |
| Data | pandas, stdlib json/gzip |

## Performance notes

- The real `CVE-2025.json` is large (tens-hundreds of MB); the first dashboard build is the only slow step
- `loader` caches parsed CVE/KEV/EPSS; `AnalyticsEngine` and `NexusEngine` cache their indexes - repeat analyses and filter changes are then in-memory and fast
- `loader.invalidate_cache()` clears caches if feed files are swapped at runtime

## Testing & CI

- `backend/tests/` - offline pytest suite (version logic, normalisation, matching, KEV-first ranking, brief). Run: `python -m pytest tests/ -q`
- `.github/workflows/ci.yml` - runs backend tests + frontend type-check/build on every push

## Security

- No authentication (local hackathon demo)
- Do not expose to public internet without hardening (auth, RBAC, rate limiting, TLS)
- The asset list is processed in memory and never persisted or sent anywhere; all vulnerability data is public OSINT

## Deployment

**Demo laptop**  
Terminal 1: `cd backend && source .venv/bin/activate && python app.py`  
Terminal 2: `cd frontend && npm run dev`  (or `./start.sh` for both)

**Containers**  
`docker compose up --build` → frontend on `:8080` (nginx serves the build and proxies `/api` to the gunicorn backend). Mount real or synthetic data into `./data` first.
