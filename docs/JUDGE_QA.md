# Vulnify - Judge Q&A

> Anticipated questions from a hackathon judge assessing **Project 1: The CVE-to-My-Stack Translator**, with concise, honest, implementation-specific answers. Organised so you can jump to whatever a judge probes. Where useful, the answer points at the file that proves it.

**Contents**
1. [The 60-second pitch](#1-the-60-second-pitch)
2. [Evaluation criteria (the official six)](#2-evaluation-criteria-the-official-six)
3. [Normalisation - the hard part](#3-normalisation--the-hard-part)
4. [Matching & version ranges](#4-matching--version-ranges)
5. [Prioritisation: KEV, EPSS, CVSS, trust](#5-prioritisation-kev-epss-cvss-trust)
6. [Data feeds & the offline constraint](#6-data-feeds--the-offline-constraint)
7. [Output, UX & the executive brief](#7-output-ux--the-executive-brief)
8. [The Nexus dashboard](#8-the-nexus-dashboard)
9. [Architecture, performance & scaling](#9-architecture-performance--scaling)
10. [Testing & quality](#10-testing--quality)
11. [Security & privacy](#11-security--privacy)
12. [Product & business](#12-product--business)
13. [Limitations & honesty](#13-limitations--honesty)
14. [Tough / "gotcha" questions](#14-tough--gotcha-questions)
15. [Demo logistics](#15-demo-logistics)

---

## 1. The 60-second pitch

**Q: What does Vulnify do, in one sentence?**
It takes a list of the software an organisation runs and returns the short, prioritised list of vulnerabilities that actually affect it - ranked by real-world exploitability, in plain English, fully offline.

**Q: Who is it for?**
The solo SMB sysadmin, the school/university IT team, and the charity volunteer from the brief's use cases - people who get a firehose of CVEs and have minutes, not hours.

**Q: What's the single most important thing you built?**
Trustworthy matching: not just "is this product affected?" but "is *your version* affected, and how confident are we?" - expressed as a version-range verdict plus a 0-100 trust score, so the user can act without second-guessing.

---

## 2. Evaluation criteria (the official six)

**Q: (Data pipeline) Can you load and parse the feeds?**
Yes - all three primary feeds plus the CPE reference. `pipeline/loader.py` parses NVD CVE JSON (FKIE/NVD-2.0 shape, also tolerant of legacy `CVE_Items` and the API `vulnerabilities` wrapper), the CISA KEV JSON, and the FIRST EPSS gzip/CSV. Parsed results are cached in-process so repeat requests are instant.

**Q: (Normalisation quality) Does your dictionary produce correct CPE matches?**
Our `cpe_dictionary.json` has 35+ curated entries (the brief asks for 15-20), including the informal variants in the sample list ("Office 365", "Microsoft 365 Apps for Business"). Exact match first, then `rapidfuzz` token-sort fuzzy match at a 75% threshold, with a version-stripping fallback. We can demo it live against the Section 10 list.

**Q: (Matching accuracy) Do you avoid false positives?**
Three layers: (1) we require the asset's `vendor:product` to actually appear in a CVE's `cpeMatch`; (2) we then check the **version range** and demote/flag out-of-range hits; (3) we attach a **trust score** and a Confirmed/Review/False-positive **status**. Out-of-range findings are explicitly labelled likely false positives.

**Q: (Prioritisation logic) Are EPSS and KEV applied correctly, with KEV on top?**
Yes: `urgency = (1000 if KEV) + EPSS×100 + CVSS×10`. The 1000-point KEV boost guarantees actively-exploited CVEs sort above everything else; within each tier we sort by EPSS then CVSS. See `ranker.urgency_score`.

**Q: (Output clarity) Could the Use Case 1 sysadmin act on it without help?**
Yes. Each finding has a one-sentence risk summary ("…actively exploited in the wild, so an unpatched system is at immediate risk…") and a concrete mitigation (the CISA required action when available, else a patch-and-restrict recommendation). The executive brief distils it further into "patch today / schedule this cycle".

**Q: (Explanation of limitations) Do you understand what the tool gets wrong?**
Yes - see §13. The most important one, silent misses, we don't just explain: we **show** every unmapped asset in the blind-spots panel.

---

## 3. Normalisation - the hard part

**Q: Why is normalisation the hardest part of this project?**
Because matching fails **silently**. NVD speaks CPE (`microsoft:365_apps`); users speak human ("Office 365 Business"). If we map a name to the wrong CPE, the genuinely-relevant CVE simply never appears - no error, just a missing row. That's why we invested in fuzzy matching *and* in making misses visible.

**Q: How does the fuzzy matcher work, exactly?**
`normalizer.normalize_asset`: case-insensitive exact lookup → `rapidfuzz.fuzz.token_sort_ratio` against the dictionary keys (≥75 wins) → if still nothing, strip trailing version digits and retry. The match method ("exact"/"fuzzy") and score feed the trust score.

**Q: What happens when a name can't be matched?**
It goes into `failed_assets` with a reason, and the UI's **blind-spots panel** lists it prominently with the warning that *no CVEs were checked* for it. Honest by design.

**Q: How would you grow the dictionary to thousands of products?**
Three paths: (1) bulk-seed from the official CPE dictionary titles; (2) a learning layer that records analyst corrections ("this name → that CPE") and feeds them back; (3) optionally an embedding/vector match for long-tail names. The architecture already isolates normalisation behind one function, so swapping the strategy is local.

**Q: Why not just use the CPE dictionary directly for matching?**
The brief itself advises using it as a *reference*, not the primary mechanism - it's huge and noisy. A curated dictionary keyed on how people actually name software is more accurate for the SMB titles that matter.

---

## 4. Matching & version ranges

**Q: How do you decide a CVE is relevant to an asset?**
`matcher.asset_cpe_matches` scans the CVE's `cpeMatch` objects; if `:vendor:product:` appears verbatim it's an **exact** CPE match, if the vendor matches and the product is a fuzzy substring it's a **wildcard** match. Only matching rows proceed.

**Q: You collect versions in the asset list - do you use them?**
Yes - this is our headline stretch goal. `version_utils` parses both sides and compares the user's version against NVD's `versionStartIncluding/Excluding` and `versionEndIncluding/Excluding` (and the explicit CPE version field). Each finding gets a verdict: **in-range**, **out-of-range**, **all-versions**, or **version-unknown**.

**Q: Show me the version logic on a concrete example.**
OpenSSL 3.0.7 against a CVE affecting `>= 3.0.0, < 3.0.8` → **in-range** (trust +12). The same asset against a CVE affecting only the `1.1.1` line → **out-of-range** → flagged a likely false positive and demoted in ranking. Both are in our test suite (`test_version_utils.py`).

**Q: What about messy versions like "22H2" or "Current"?**
We parse a best-effort numeric tuple; if a string carries no comparable number ("Current", "Latest") we return **version-unknown** and *never* mark it out-of-range. The guiding rule: when unsure, don't hide a finding.

**Q: If several CPE rows disagree, which verdict wins?**
A precedence rule (`aggregate_verdict`): a single **in-range** row beats any number of out-of-range rows, so we never suppress a genuine hit because of an unrelated version row. Out-of-range only "wins" when *every* relevant row is out of range.

**Q: Could you still miss a CVE that has no CPE data?**
Yes. NVD enrichment is selective as of 2026 (KEV/federal CVEs prioritised), so some records lack CPE configurations and can't be matched by product. We acknowledge this and rely on KEV/EPSS signals where CPE is absent.

---

## 5. Prioritisation: KEV, EPSS, CVSS, trust

**Q: What's the urgency formula and why those weights?**
`(1000 if KEV) + EPSS×100 + CVSS×10`. KEV is the strongest possible signal - confirmed real-world exploitation - so it dominates. EPSS (0-1 probability) is scaled to be the primary tie-breaker; CVSS (0-10 severity) is a secondary nudge. The result mirrors how enterprise SOCs triage.

**Q: What is the trust score and how is it computed?**
A 0-100 confidence that the finding genuinely applies to *your* asset. It rewards an exact CPE match, a confident name normalisation, version evidence (in-range), and the presence of CVSS/EPSS/KEV signals; it penalises out-of-range versions heavily (-40). See the formula in the README §8 and `ranker.compute_trust_score`.

**Q: How is trust different from CVSS?**
CVSS answers "how bad if exploited?" Trust answers "are we sure this even applies to you?" A Critical CVSS with low trust (e.g. fuzzy name match, version out of range) is exactly the kind of false alarm we want the admin to deprioritise - and we make that visible.

**Q: Why keep likely false positives at all - why not drop them?**
Because "probably doesn't apply" isn't "certainly doesn't apply", and hiding things erodes trust. We keep them, label them, demote them, and let the user filter them out with one click.

**Q: EPSS vs CVSS - which matters more and why?**
For *prioritisation*, EPSS, because it reflects current real-world threat activity rather than theoretical severity. A CVSS 9.8 with EPSS 0.2% is less urgent today than a CVSS 7.5 with EPSS 70%. KEV trumps both.

---

## 6. Data feeds & the offline constraint

**Q: Which feeds, and where from?**
NVD CVE via the Fraunhofer **FKIE** community reconstruction (`CVE-2025.json`), **CISA KEV** (`known_exploited_vulnerabilities.json`), **FIRST EPSS** (daily CSV). Full URLs, fields and licences are in `docs/DATA_SOURCES.md`.

**Q: Do you call any live API at runtime?**
No - that's the hard constraint and we honour it. `scripts/download_data.sh` fetches the feeds once, ahead of time; at runtime everything reads local files. Even the world map geography is bundled locally.

**Q: The room has no shared drive / no network - can you still demo?**
Yes. `python3 scripts/make_demo_data.py` generates a clearly-labelled **synthetic** dataset in the exact feed shapes, so the entire pipeline and UI run with zero network. We never present synthetic data as real.

**Q: Why FKIE instead of the official NVD feed?**
NIST retired the legacy 1.1 JSON feeds in August 2025; the FKIE reconstruction mirrors NVD in per-year JSON and is the most practical offline source - exactly as the brief recommends.

**Q: How fresh is the data?**
As fresh as the last download. KEV updates on US business days, EPSS daily, NVD continuously. In production we'd schedule a nightly refresh; `loader.invalidate_cache()` exists to hot-swap without a restart.

**Q: How big is the dataset and does that hurt the demo?**
The real `CVE-2025.json` is large (tens to hundreds of MB). We parse it once and cache, so the first dashboard build is the only slow step; analyses afterwards are instant.

---

## 7. Output, UX & the executive brief

**Q: What exactly does a finding show?**
CVE ID, the asset in the user's own naming, CVSS, EPSS (% and percentile), KEV flag, ransomware flag, version verdict + affected range, weakness (CWE), trust score with a meter, a Confirmed/Review/FP status, a plain-English risk summary, a recommended mitigation, the matched CPE evidence, and NVD/MITRE/vendor links.

**Q: What's the executive brief?**
A one-page Markdown memo (`pipeline/brief.py`) with an executive summary, "patch today", "schedule this cycle", a coverage/blind-spots section, a how-to-read key, and honest limitations. You can copy it, download `.md`, or print to PDF from the modal. It's the brief's "one-page summary" stretch goal, aimed at the Use Case 2 weekly report.

**Q: Can I get machine-readable output?**
Yes - `POST /api/analyze` returns full JSON; `POST /api/analyze/export` returns CSV; the CLI writes CSV/JSON/Markdown with `--csv/--json/--brief`.

**Q: Is the UI accessible / usable on a projector?**
Dark high-contrast theme, large KPI tiles, semantic buttons with `aria-expanded`, keyboard-reachable controls, and chips/search to slice results - it reads well on a big screen.

---

## 8. The Nexus dashboard

**Q: Is the dashboard just eye candy, or is it real data?**
Real. Every chart, the map, the industry/vendor/country breakdowns and the confirmed-exploit table are aggregated from the loaded NVD/KEV/EPSS records via an in-memory record index (`pipeline/nexus.py`).

**Q: Is the live feed fake?**
No. It replays genuine NVD publications from the last 21 days and reveals real CISA KEV records progressively. The inputs/second rate is derived from real peak hourly publication counts. The processed/queue/confirmed counters share one model so the confirmed stat always equals the confirmed table length.

**Q: Are the filters actually real-time over the whole dataset?**
Yes - we build a flat record index once, then filter and re-aggregate in memory per request, so industry/vendor/country/severity/status/date/threat-type filters stay interactive even over tens of thousands of CVEs.

**Q: Where do the country and industry labels come from?**
Country = vendor HQ mapping (`vendor_countries.json` / `vendor_locations.json`); industry/sector = keyword taxonomies over vendor + product names. These are heuristics on real data - **not** fields inside the CVE and **not** attack geolocation - and we say so explicitly.

---

## 9. Architecture, performance & scaling

**Q: Walk me through the architecture.**
Python/Flask backend with a pure-function pipeline (loader → normalizer → matcher → version → ranker, plus analytics & nexus engines), a typed React/Vite frontend, and a CLI sharing the same pipeline. No database - everything is in memory, as the brief allows. See `docs/ARCHITECTURE.md`.

**Q: Why no database?**
The data is read-only reference data that fits in memory and refreshes in bulk. A DB would add ops overhead without benefit at this scale. For multi-tenant SaaS we'd add Postgres for *users/assets/history*, not for the CVE corpus (which would move to a search index).

**Q: How does it scale to a real org with thousands of assets?**
Matching is linear in (CVEs × assets) but the per-CVE work is cheap and the corpus is cached. For large fleets we'd pre-index CVEs by vendor:product so each asset is an O(1) lookup, run analyses as background jobs, and cache per-asset results. The pipeline boundaries already make that a drop-in change.

**Q: What's the caching strategy?**
`loader` caches parsed CVE/KEV/EPSS; `AnalyticsEngine` and `NexusEngine` cache their built indexes. First build is the only cost; everything after is a filter/aggregate over memory.

**Q: Concurrency / multiple users?**
The Docker image runs gunicorn with multiple workers; each holds its own cached index. State is read-only, so there are no cross-request data hazards.

---

## 10. Testing & quality

**Q: Did you test any of this?**
Yes - a pytest suite (`backend/tests/`) runs fully offline on in-memory fixtures and covers version parsing & range logic, normalisation (exact + fuzzy), CPE matching to the right product, KEV-first ranking, the brief's required output columns, and blind-spot reporting.

**Q: How do you prevent regressions?**
GitHub Actions CI runs the backend tests and a frontend type-check/build on every push (`.github/workflows/ci.yml`).

**Q: How do you know the version logic is right and not just plausible?**
The edge cases are pinned by tests: inclusive start vs exclusive end (3.0.8 is *out* of `< 3.0.8`), unknown versions never become out-of-range, wildcard-no-bounds is all-versions, and in-range beats out-of-range in aggregation.

---

## 11. Security & privacy

**Q: Is the asset list sensitive? Where does it go?**
An asset inventory is sensitive (it's a map of what to attack). In this build it's processed in memory and never persisted or sent anywhere - there are no outbound calls. For SaaS we'd encrypt at rest, scope by tenant, and offer self-hosting.

**Q: Any injection or input-safety concerns?**
Input is treated as plain text lines; we don't `eval` or shell-out on it. The brief modal renders Markdown through a small renderer that HTML-escapes content before applying formatting, so pasted asset names can't inject markup.

**Q: Is this safe to expose on the internet as-is?**
No - it's a local/demo build with no auth. Productionising means auth, RBAC, rate limiting and TLS (see roadmap). All vulnerability data itself is public OSINT.

---

## 12. Product & business

**Q: Doesn't this already exist (Qualys, Tenable, Rapid7)?**
Those are excellent but heavy and expensive - built for enterprises with dedicated security teams. The brief's users (40-person firms, schools, charities) can't run a scanner fleet. Vulnify is deliberately lightweight: paste a list, get an answer, offline. The brief literally notes this gap is why a commodity tool doesn't exist.

**Q: What's the wedge / who pays?**
MSPs and IT-support shops serving many SMBs: one analyst produces per-client weekly briefs in minutes. Pricing per managed organisation. The executive brief is the artefact they'd bill against.

**Q: How is this different from just reading the KEV catalogue?**
KEV tells you what's exploited *somewhere*; it doesn't tell you what's exploited in software *you run*. Vulnify intersects KEV/EPSS/NVD with *your* stack and *your* versions - that intersection is the product.

**Q: What would make it a real product (your roadmap)?**
Auth + multi-tenant workspaces, scheduled re-scans with email/Slack digests, asset import from CMDB/Intune/Nessus, SBOM (CycloneDX) ingestion, Jira/ServiceNow ticket push, and a normalisation layer that learns from analyst corrections.

**Q: What's the metric that proves value?**
Reduction in "time from CVE publication to the right patch decision", and the false-positive rate the admin has to wade through - both of which our version check and trust score directly attack.

---

## 13. Limitations & honesty

**Q: What's the biggest weakness of the whole approach?**
Silent misses from imperfect normalisation. If a name maps to the wrong CPE, the CVE never appears. We mitigate (fuzzy match) and, crucially, **expose** every unmatched asset - but a wrongly-mapped (not unmapped) name is the residual risk.

**Q: Could you show a false positive in your own output?**
Yes, and we'd point at one: an out-of-range version flagged as a likely false positive. Owning that on stage is the point - it shows the tool reasons about applicability rather than dumping every product hit.

**Q: Where could the version logic be wrong?**
Non-numeric or vendor-specific schemes (date builds, channel names like "22H2") that don't compare cleanly. We fail safe to "unconfirmed" rather than guess.

**Q: Is the country map meaningful?**
It shows where vulnerable software *originates* (vendor HQ), not where attacks happen. It's a useful lens on supply concentration, not threat geolocation - and we label it that way.

---

## 14. Tough / "gotcha" questions

**Q: If I paste one product, why do I get dozens of CVEs?**
Because a popular product genuinely has many disclosed CVEs across versions. That's exactly why prioritisation exists - sort by KEV/EPSS, filter to in-range versions, and the actionable set collapses to a handful. Try the "KEV" and "Version in range" chips live.

**Q: Two products, same CPE - do you double count?**
No. Matches are de-duplicated per `(cve_id, vendor, product)` in the matcher.

**Q: Your EPSS percentile and probability disagree with what I see on FIRST today.**
We pin to the EPSS file downloaded for the event (offline constraint). Re-run `download_data.sh` and it tracks the latest daily scores.

**Q: What if NVD has no CVSS for a CVE?**
We label severity "Unscored" and still rank it via KEV/EPSS; trust simply doesn't get the CVSS bonus. Nothing crashes - `extract_cvss` returns `None` gracefully.

**Q: Prove the KEV-first claim.**
In the sample run, every top-ranked finding carries the KEV badge before any non-KEV item appears, because of the +1000 boost. There's a test for it (`test_kev_is_ranked_first`).

**Q: Is the AI/LLM doing the matching?**
No. Matching is deterministic CPE + version logic; the plain-English summaries are template-based. That's intentional - it's auditable and reproducible, with no hallucination risk.

**Q: What happens on a totally unknown product name?**
It's reported as unmatched (blind spot), not silently dropped. We'd rather tell you "we couldn't check this" than imply it's clean.

---

## 15. Demo logistics

**Q: How long to stand it up cold?**
`./scripts/download_data.sh` (or `make_demo_data.py` offline) → `./start.sh`. Two terminals, under a minute once data is present. Docker: `docker compose up --build`.

**Q: What's the tightest 90-second demo?**
Stack Analyzer → "Run hackathon sample" → point at the KEV-first ordering and a version-in-range vs out-of-range pair → open the executive brief → show the blind-spots panel. Then one filter on the Nexus dashboard to show it re-compute live.

**Q: What should we read first?**
This file and `docs/PITCH.md`. For proof, `backend/data/cpe_dictionary.json` (normalisation), `pipeline/version_utils.py` (version logic), and `data/sample_asset_list.txt` (the official input).
