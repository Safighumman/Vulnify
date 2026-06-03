import { useMemo, useState } from 'react';
import type { AnalysisResponse, CveResult, VersionStatus } from '../api';
import { exportCsv, fetchBrief } from '../api';
import { BriefModal } from './BriefModal';

interface Props {
  assets: string;
  onAssetsChange: (v: string) => void;
  onAnalyze: () => void;
  onSample: () => void;
  onLoadSampleText: () => void;
  loading: boolean;
  result: AnalysisResponse | null;
}

type FilterKey =
  | 'all'
  | 'confirmed'
  | 'review'
  | 'false_positive'
  | 'kev'
  | 'critical'
  | 'in_range';

function severityClass(sev: string) {
  return `sev-${sev.toLowerCase()}`;
}

function statusMeta(status: CveResult['status']) {
  switch (status) {
    case 'confirmed':
      return { label: 'Confirmed', cls: 'st-confirmed' };
    case 'review':
      return { label: 'Needs review', cls: 'st-review' };
    default:
      return { label: 'Likely false positive', cls: 'st-false' };
  }
}

function trustClass(t: number) {
  if (t >= 75) return 'trust-high';
  if (t >= 50) return 'trust-mid';
  return 'trust-low';
}

function versionMeta(row: CveResult): { cls: string; text: string } | null {
  const v = row.asset_version ? row.asset_version : 'version';
  switch (row.version_status as VersionStatus) {
    case 'in_range':
      return { cls: 'vchip in', text: `✓ ${v} in affected range` };
    case 'out_of_range':
      return { cls: 'vchip out', text: `⚠ ${v} may be out of range` };
    case 'all_versions':
      return { cls: 'vchip all', text: 'All versions affected' };
    case 'version_unknown':
      return { cls: 'vchip unk', text: 'Version not specified' };
    default:
      return null;
  }
}

function FindingCard({ row }: { row: CveResult }) {
  const [open, setOpen] = useState(false);
  const st = statusMeta(row.status);
  const vm = versionMeta(row);

  return (
    <div className={`finding-card ${severityClass(row.severity)}`}>
      <button
        type="button"
        className="finding-head"
        onClick={() => setOpen((o) => !o)}
        aria-expanded={open}
      >
        <span className="finding-rank">#{row.rank}</span>
        <div className="finding-id-block">
          <span className="finding-id">{row.cve_id}</span>
          <span className="finding-asset">{row.affected_asset}</span>
        </div>
        <div className="finding-badges">
          <span className={`badge sev ${severityClass(row.severity)}`}>
            {row.severity}
          </span>
          {row.kev && <span className="badge kev">KEV</span>}
          {row.ransomware === 'Known' && (
            <span className="badge ransom">Ransomware</span>
          )}
          {vm && <span className={`badge ${vm.cls}`}>{vm.text}</span>}
          <span className={`badge status ${st.cls}`}>{st.label}</span>
        </div>
        <div className="finding-metrics">
          <div className="metric-mini">
            <span className="mm-label">CVSS</span>
            <span className="mm-value">{row.cvss ?? '-'}</span>
          </div>
          <div className="metric-mini">
            <span className="mm-label">EPSS</span>
            <span className="mm-value">{(row.epss * 100).toFixed(1)}%</span>
          </div>
          <div className="metric-mini trust">
            <span className="mm-label">Trust</span>
            <span className={`mm-value ${trustClass(row.trust_score)}`}>
              {row.trust_score}%
            </span>
          </div>
        </div>
        <span className={`chevron ${open ? 'open' : ''}`}>⌄</span>
      </button>

      <div className="trust-bar-track">
        <div
          className={`trust-bar-fill ${trustClass(row.trust_score)}`}
          style={{ width: `${row.trust_score}%` }}
        />
      </div>

      {open && (
        <div className="finding-body">
          <div className="fb-grid">
            <div className="fb-section">
              <h4>Risk summary</h4>
              <p>{row.risk_summary}</p>
            </div>
            <div className="fb-section">
              <h4>Recommended mitigation</h4>
              <p>{row.mitigation}</p>
            </div>
          </div>

          <div className="fb-section">
            <h4>Why this matched</h4>
            <div className="fb-evidence">
              <span className="ev-row">
                <em>Normalisation</em>
                {row.original_asset ?? row.affected_asset} →{' '}
                <code>
                  {row.vendor}:{row.product}
                </code>{' '}
                ({row.cpe_precision ?? 'cpe'} CPE match)
              </span>
              {row.matched_cpe && (
                <span className="ev-row">
                  <em>Matched CPE</em>
                  <code className="ev-cpe">{row.matched_cpe}</code>
                </span>
              )}
              <span className="ev-row">
                <em>Version</em>
                {row.version_label || 'n/a'}
                {row.affected_range ? ` - affected: ${row.affected_range}` : ''}
              </span>
            </div>
          </div>

          <div className="fb-meta">
            {row.weakness && (
              <span className="fb-chip">
                Weakness: {row.weakness}
                {row.weakness_id ? ` (${row.weakness_id})` : ''}
              </span>
            )}
            <span className="fb-chip">Asset: {row.affected_asset}</span>
            {row.vendor && <span className="fb-chip">Vendor: {row.vendor}</span>}
            <span className="fb-chip">
              EPSS pct: {(row.epss_percentile * 100).toFixed(0)}%
            </span>
          </div>

          {row.description && (
            <div className="fb-section">
              <h4>Technical description</h4>
              <p className="fb-desc">{row.description}</p>
            </div>
          )}

          <div className="fb-links">
            <h4>CVE documentation &amp; references</h4>
            <div className="fb-link-row">
              <a href={row.cve_url} target="_blank" rel="noreferrer" className="doc-link primary">
                NVD full detail ↗
              </a>
              <a href={row.mitre_url} target="_blank" rel="noreferrer" className="doc-link">
                MITRE record ↗
              </a>
              {row.references.map((ref) => (
                <a
                  key={ref.url}
                  href={ref.url}
                  target="_blank"
                  rel="noreferrer"
                  className="doc-link ref"
                >
                  {ref.label} ↗
                </a>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

function AssetCoverage({ result }: { result: AnalysisResponse }) {
  const normalized = result.assets_normalized ?? [];
  const failed = result.failed_assets ?? [];
  if (!normalized.length && !failed.length) return null;

  return (
    <div className="coverage-panel panel">
      <div className="coverage-col">
        <h3>
          Recognised assets <span className="coverage-count ok">{normalized.length}</span>
        </h3>
        <div className="coverage-list">
          {normalized.map((a) => (
            <div key={a.original} className="coverage-item">
              <span className="coverage-name">{a.original}</span>
              <code className="coverage-cpe">{a.cpe.replace('cpe:2.3:', '')}</code>
              <span className={`coverage-method ${a.match_method}`}>
                {a.match_method}
                {a.match_method === 'fuzzy' ? ` ${Math.round(a.match_score)}%` : ''}
              </span>
            </div>
          ))}
        </div>
      </div>
      <div className="coverage-col">
        <h3>
          Blind spots <span className={`coverage-count ${failed.length ? 'warn' : 'ok'}`}>{failed.length}</span>
        </h3>
        {failed.length ? (
          <>
            <p className="coverage-note">
              These could not be mapped to a CPE, so <strong>no CVEs were checked</strong> for
              them. This is the project's classic silent-miss risk - refine the name or extend
              the dictionary.
            </p>
            <div className="coverage-list">
              {failed.map((f) => (
                <div key={f.name} className="coverage-item failed">
                  <span className="coverage-name">{f.name}</span>
                  <span className="coverage-reason">{f.reason}</span>
                </div>
              ))}
            </div>
          </>
        ) : (
          <p className="coverage-note ok">
            Every supplied asset mapped to a CPE. No silent misses from unmatched names.
          </p>
        )}
      </div>
    </div>
  );
}

export function Analyzer({
  assets,
  onAssetsChange,
  onAnalyze,
  onSample,
  onLoadSampleText,
  loading,
  result,
}: Props) {
  const [filter, setFilter] = useState<FilterKey>('all');
  const [search, setSearch] = useState('');
  const [limit, setLimit] = useState(40);
  const [exporting, setExporting] = useState(false);
  const [brief, setBrief] = useState<string | null>(null);
  const [briefLoading, setBriefLoading] = useState(false);

  const rows = result?.results ?? [];

  const filtered = useMemo(() => {
    const q = search.trim().toUpperCase();
    return rows.filter((r) => {
      if (filter === 'confirmed' && r.status !== 'confirmed') return false;
      if (filter === 'review' && r.status !== 'review') return false;
      if (filter === 'false_positive' && r.status !== 'false_positive') return false;
      if (filter === 'kev' && !r.kev) return false;
      if (filter === 'critical' && r.severity !== 'Critical') return false;
      if (filter === 'in_range' && r.version_status !== 'in_range') return false;
      if (q) {
        const hay = `${r.cve_id} ${r.affected_asset} ${r.weakness ?? ''}`.toUpperCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [rows, filter, search]);

  const visible = filtered.slice(0, limit);

  const handleExport = async () => {
    setExporting(true);
    try {
      await exportCsv(assets || '');
    } catch {
      /* ignore */
    } finally {
      setExporting(false);
    }
  };

  const handleBrief = async () => {
    setBriefLoading(true);
    try {
      const res = await fetchBrief(assets || '');
      setBrief(res.brief);
    } catch {
      /* ignore */
    } finally {
      setBriefLoading(false);
    }
  };

  const s = result?.summary;
  const hasResult = !loading && result?.success && s;

  return (
    <div className="analyzer tab-panel">
      <div className="analyzer-input-bar panel">
        <div className="aib-left">
          <h2>Software stack input</h2>
          <p className="nexus-section-desc" style={{ margin: '0.25rem 0 0.75rem' }}>
            One product per line. Format: <code>Product Name | Version</code> - version is
            optional but unlocks version-range matching.
          </p>
          <textarea
            className="assets-input"
            value={assets}
            onChange={(e) => onAssetsChange(e.target.value)}
            placeholder="Microsoft 365 Apps for Business | Current&#10;Windows Server 2022 | 21H2&#10;OpenSSL | 3.0.7&#10;Google Chrome | Latest"
          />
        </div>
        <div className="aib-actions">
          <button className="btn" onClick={onAnalyze} disabled={loading}>
            {loading ? 'Analyzing…' : 'Analyze my stack'}
          </button>
          <button className="btn secondary" onClick={onSample} disabled={loading}>
            Run hackathon sample
          </button>
          <button className="btn secondary" onClick={onLoadSampleText}>
            Load sample text
          </button>
          {rows.length > 0 && (
            <>
              <button className="btn secondary" onClick={handleBrief} disabled={briefLoading}>
                {briefLoading ? 'Building…' : 'Executive brief'}
              </button>
              <button className="btn secondary" onClick={handleExport} disabled={exporting}>
                {exporting ? 'Exporting…' : 'Export CSV'}
              </button>
            </>
          )}
        </div>
      </div>

      {!loading && !result && (
        <div className="analyzer-hero panel">
          <h3>Turn a flood of CVEs into a short, prioritised action list</h3>
          <p>
            Paste the software your organisation runs. Vulnify normalises each name to its
            official CPE, matches it against real NVD CVE records, then ranks what matters using
            <strong> CISA KEV</strong> (confirmed exploitation), <strong>FIRST EPSS</strong>{' '}
            (exploit probability) and <strong>CVSS</strong> (severity) - with a trust score and
            version-range check on every finding.
          </p>
          <button className="btn" onClick={onSample}>
            Try it with the official sample list →
          </button>
        </div>
      )}

      {loading && (
        <div className="loading">
          <div className="loading-spinner" />
          <p>Matching CVEs against NVD + EPSS + KEV…</p>
        </div>
      )}

      {!loading && result?.error && <div className="error-box">{result.error}</div>}

      {hasResult && (
        <>
          <div className="analyzer-kpis">
            <div className="kpi">
              <span className="kpi-label">Total findings</span>
              <span className="kpi-value">{s.matched_cves.toLocaleString()}</span>
            </div>
            <div className="kpi kev">
              <span className="kpi-label">Actively exploited (KEV)</span>
              <span className="kpi-value">{s.kev_count.toLocaleString()}</span>
            </div>
            <div className="kpi critical">
              <span className="kpi-label">Critical</span>
              <span className="kpi-value">{s.critical_cvss_count.toLocaleString()}</span>
            </div>
            <div className="kpi confirmed">
              <span className="kpi-label">Confirmed</span>
              <span className="kpi-value">{s.confirmed_count.toLocaleString()}</span>
            </div>
            <div className="kpi review">
              <span className="kpi-label">Version in range</span>
              <span className="kpi-value">
                {(s.version_in_range_count ?? 0).toLocaleString()}
              </span>
            </div>
            <div className="kpi false">
              <span className="kpi-label">Likely false positive</span>
              <span className="kpi-value">{s.false_positive_count.toLocaleString()}</span>
            </div>
          </div>

          <AssetCoverage result={result} />

          <div className="analyzer-toolbar">
            <div className="filter-chips">
              {([
                ['all', 'All'],
                ['confirmed', 'Confirmed'],
                ['review', 'Needs review'],
                ['false_positive', 'False positive'],
                ['kev', 'KEV'],
                ['critical', 'Critical'],
                ['in_range', 'Version in range'],
              ] as [FilterKey, string][]).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  className={`chip ${filter === key ? 'active' : ''}`}
                  onClick={() => {
                    setFilter(key);
                    setLimit(40);
                  }}
                >
                  {label}
                </button>
              ))}
            </div>
            <input
              className="finding-search"
              placeholder="Search CVE, asset, or weakness…"
              value={search}
              onChange={(e) => {
                setSearch(e.target.value);
                setLimit(40);
              }}
            />
          </div>

          <div className="findings-list">
            {visible.length === 0 ? (
              <p className="nexus-feed-empty">No findings match this filter.</p>
            ) : (
              visible.map((row) => (
                <FindingCard key={`${row.cve_id}-${row.affected_asset}`} row={row} />
              ))
            )}
          </div>

          {filtered.length > limit && (
            <div style={{ textAlign: 'center', marginTop: '1rem' }}>
              <button className="btn secondary" onClick={() => setLimit((l) => l + 40)}>
                Show more ({filtered.length - limit} remaining)
              </button>
            </div>
          )}
        </>
      )}

      {brief && <BriefModal markdown={brief} onClose={() => setBrief(null)} />}
    </div>
  );
}
