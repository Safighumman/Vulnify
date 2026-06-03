import { useMemo, useState } from 'react';
import { createPortal } from 'react-dom';

interface Props {
  markdown: string;
  onClose: () => void;
}

function escapeHtml(s: string): string {
  return s
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function inline(s: string): string {
  // bold, italics, inline code - applied after HTML escaping.
  return escapeHtml(s)
    .replace(/`([^`]+)`/g, '<code>$1</code>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/_([^_]+)_/g, '<em>$1</em>');
}

/** Minimal, safe Markdown → HTML for the brief (headings, lists, bold, hr). */
function renderMarkdown(md: string): string {
  const lines = md.split('\n');
  const out: string[] = [];
  let inList = false;
  const closeList = () => {
    if (inList) {
      out.push('</ul>');
      inList = false;
    }
  };
  for (const raw of lines) {
    const line = raw.trimEnd();
    if (/^#\s+/.test(line)) {
      closeList();
      out.push(`<h1>${inline(line.replace(/^#\s+/, ''))}</h1>`);
    } else if (/^##\s+/.test(line)) {
      closeList();
      out.push(`<h2>${inline(line.replace(/^##\s+/, ''))}</h2>`);
    } else if (/^###\s+/.test(line)) {
      closeList();
      out.push(`<h3>${inline(line.replace(/^###\s+/, ''))}</h3>`);
    } else if (/^[-*]\s+/.test(line)) {
      if (!inList) {
        out.push('<ul>');
        inList = true;
      }
      out.push(`<li>${inline(line.replace(/^[-*]\s+/, ''))}</li>`);
    } else if (line === '') {
      closeList();
    } else {
      closeList();
      out.push(`<p>${inline(line)}</p>`);
    }
  }
  closeList();
  return out.join('\n');
}

export function BriefModal({ markdown, onClose }: Props) {
  const [copied, setCopied] = useState(false);
  const html = useMemo(() => renderMarkdown(markdown), [markdown]);

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(markdown);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      /* ignore */
    }
  };

  const download = () => {
    const blob = new Blob([markdown], { type: 'text/markdown' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'vulnify_priority_brief.md';
    a.click();
    URL.revokeObjectURL(url);
  };

  const print = () => {
    const w = window.open('', '_blank', 'width=820,height=1000');
    if (!w) return;
    w.document.write(
      `<!doctype html><html><head><title>Vulnify Priority Brief</title>` +
        `<style>body{font:14px/1.6 -apple-system,Segoe UI,Roboto,sans-serif;color:#111;max-width:720px;margin:40px auto;padding:0 24px}` +
        `h1{font-size:24px;border-bottom:2px solid #7c5cff;padding-bottom:8px}h2{font-size:17px;margin-top:24px;color:#5a3fd4}` +
        `code{background:#f3f3f7;padding:2px 5px;border-radius:4px;font-size:12px}ul{padding-left:20px}li{margin:4px 0}` +
        `</style></head><body>${html}</body></html>`
    );
    w.document.close();
    w.focus();
    setTimeout(() => w.print(), 250);
  };

  // Portal to <body> so the fixed overlay escapes any transformed/filtered
  // ancestor (which would otherwise become its containing block).
  return createPortal(
    <div className="brief-overlay" onClick={onClose}>
      <div className="brief-modal" onClick={(e) => e.stopPropagation()}>
        <div className="brief-modal-head">
          <h3>Executive priority brief</h3>
          <div className="brief-actions">
            <button className="btn secondary sm" onClick={copy}>
              {copied ? 'Copied ✓' : 'Copy'}
            </button>
            <button className="btn secondary sm" onClick={download}>
              Download .md
            </button>
            <button className="btn secondary sm" onClick={print}>
              Print / PDF
            </button>
            <button className="btn sm" onClick={onClose}>
              Close
            </button>
          </div>
        </div>
        <div
          className="brief-modal-body markdown-body"
          dangerouslySetInnerHTML={{ __html: html }}
        />
      </div>
    </div>,
    document.body
  );
}
