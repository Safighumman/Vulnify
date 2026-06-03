# Vulnify - Tech Stack: One Page for Judges

## What we built

| Layer | Technology | Version / notes |
|-------|------------|-----------------|
| **Core language** | Python | 3.10+ |
| **Data processing** | pandas, stdlib json | In-memory, no database |
| **Fuzzy matching** | rapidfuzz | Normalises "Office 365" → CPE |
| **API** | Flask + flask-cors | Port 5001 |
| **CLI** | tabulate | `run_analysis.py` |
| **Frontend** | React 19 + TypeScript | Vite |
| **Charts** | Recharts | Donut, radial gauges, gradient bars, area |
| **Map** | react-simple-maps | Offline world choropleth (bundled topojson) |
| **Icons** | lucide-react | Sidebar / UI |
| **Dev proxy** | Vite | `/api` → Flask |

## Data (all offline, real)

| Feed | Source | Local file |
|------|--------|------------|
| CVE | FKIE NVD mirror | `data/CVE-2025.json` (~44k CVEs) |
| KEV | CISA | `data/known_exploited_vulnerabilities.json` |
| EPSS | FIRST / Empirical Security | `data/epss_scores-latest.csv` |

## Key algorithms

1. **Normalise** asset name → CPE (dictionary + fuzzy 75% threshold); unmatched names surfaced as blind spots
2. **Match** CVE if NVD `cpeMatch` contains `:vendor:product:` (exact) or vendor + fuzzy product (wildcard)
3. **Version check** user version vs NVD `versionStart/End` bounds → in / out / all / unknown (fail-safe on unparseable versions)
4. **Rank** `urgency = 1000×KEV + 100×EPSS + 10×CVSS` (out-of-range ×0.4)
5. **Trust score** CPE precision + normalisation quality + version evidence + KEV/CVSS/EPSS (0-100); drives Confirmed/Review/False-positive status
6. **Brief** render a one-page Markdown executive brief from the result
7. **Classify** each CVE into an industry and org sector from vendor/product taxonomies
8. **Index + query** build a flat record index once, then filter/aggregate per request for the dashboard

## Repository map

- `backend/pipeline/`: all business logic (loader, normalizer, matcher, ranker, analytics, nexus, service)
- `backend/data/`: cpe_dictionary, vendor_countries, vendor_locations, sector_taxonomy, industry_taxonomy, cwe_categories
- `frontend/src/components/Nexus.tsx`: multi-page dashboard (overview, live, threats, geo, industries, sectors, vendors, exploits)
- `frontend/src/components/WorldMap.tsx`: offline world threat map
- `frontend/src/components/Sidebar.tsx`, `FilterBar.tsx`, `Analyzer.tsx`
- `frontend/public/world-110m.json`: bundled map geography
- `docs/PITCH.md`: 5-minute script

## Commands to demo

```bash
./scripts/download_data.sh        # once (or: python3 scripts/make_demo_data.py - offline)
./start.sh                        # both servers   (or: docker compose up --build)
python run_analysis.py data/sample_asset_list.txt --brief brief.md   # terminal demo
cd backend && python -m pytest tests/ -q                              # tests
```

## Engineering quality

- **Tests**: offline pytest suite (`backend/tests/`) for version logic, matching, ranking, brief
- **CI**: GitHub Actions runs backend tests + frontend build on every push
- **Containers**: `docker compose up --build` (gunicorn backend + nginx frontend)
- **Offline fallback**: `scripts/make_demo_data.py` generates synthetic feeds when there's no network

## Team talking points

- Solves **information overload** for SMB IT (brief Use Case 1)
- **Hardest part**: normalisation (silent misses if wrong CPE) - mitigated *and made visible*
- **Differentiators**: version-range matching, trust score + false-positive control per finding, one-page executive brief, industry/sector filtering, offline world threat map, synced live ingestion feed
- **Honest limits**: EPSS predictive, KEV US-confirmed, countries = vendor HQ, industry = heuristic on vendor/product names, version match best-effort
- Full Q&A in `docs/JUDGE_QA.md`
