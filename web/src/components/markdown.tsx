// Small Markdown renderer for release notes: headings, lists, code, quotes, links,
// bold/italic. Builds React elements only (no innerHTML), links only http(s).
import type { ReactNode } from 'react';

/** True when text uses Markdown syntax; plain text (Debian changelogs) stays in a <pre>. */
export function looksLikeMarkdown(text: string): boolean {
  return /^#{1,6}\s*\S/m.test(text) || /\*\*[^*]+\*\*/.test(text) || /\]\(https?:\/\//.test(text) || /^```/m.test(text);
}

const INLINE = /(`[^`]+`)|(\*\*[^*]+\*\*|__[^_]+__)|(\[[^\]]+\]\(https?:\/\/[^\s)]+\))|(https?:\/\/[^\s<>()]+[^\s<>().,;:!?'"])|(\*[^*\s][^*]*\*|_[^_\s][^_]*_)/g;

function inline(text: string, key: string): ReactNode[] {
  const out: ReactNode[] = [];
  let last = 0;
  let i = 0;
  for (const m of text.matchAll(INLINE)) {
    const at = m.index ?? 0;
    if (at > last) out.push(text.slice(last, at));
    const k = `${key}-${i++}`;
    const s = m[0];
    if (m[1]) out.push(<code key={k}>{s.slice(1, -1)}</code>);
    else if (m[2]) out.push(<strong key={k}>{inline(s.slice(2, -2), k)}</strong>);
    else if (m[3]) {
      const sep = s.indexOf('](');
      out.push(<a key={k} href={s.slice(sep + 2, -1)} target="_blank" rel="noreferrer">{inline(s.slice(1, sep), k)}</a>);
    } else if (m[4]) out.push(<a key={k} href={s} target="_blank" rel="noreferrer">{s}</a>);
    else out.push(<em key={k}>{inline(s.slice(1, -1), k)}</em>);
    last = at + s.length;
  }
  if (last < text.length) out.push(text.slice(last));
  return out;
}

// Release notes often carry a little HTML (<br>, <details>, comments): drop the tags.
function clean(text: string): string {
  return text.replace(/<!--[\s\S]*?-->/g, '').replace(/<br\s*\/?>/gi, '\n').replace(/<\/?(details|summary|p|div|span|img|sub|sup|kbd|b|i|strong|em|a|h\d|ul|ol|li)\b[^>]*>/gi, '').replace(/\r/g, '');
}

type List = { ordered: boolean; items: { depth: number; text: string }[] };

export function Markdown({ text }: { text: string }) {
  const lines = clean(text).split('\n');
  const blocks: ReactNode[] = [];
  let para: string[] = [];
  let list: List | null = null;
  let quote: string[] = [];
  const flushPara = () => { if (para.length) blocks.push(<p key={blocks.length}>{inline(para.join(' '), 'p' + blocks.length)}</p>); para = []; };
  const flushList = () => {
    if (!list) return;
    const k = 'l' + blocks.length;
    const items = list.items.map((it, j) => <li key={j} style={it.depth ? { marginLeft: it.depth * 16 } : undefined}>{inline(it.text, `${k}-${j}`)}</li>);
    blocks.push(list.ordered ? <ol key={k}>{items}</ol> : <ul key={k}>{items}</ul>);
    list = null;
  };
  const flushQuote = () => { if (quote.length) blocks.push(<blockquote key={blocks.length}>{inline(quote.join(' '), 'q' + blocks.length)}</blockquote>); quote = []; };
  const flush = () => { flushPara(); flushList(); flushQuote(); };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^\s*```/.test(line)) {
      flush();
      const code: string[] = [];
      for (i++; i < lines.length && !/^\s*```/.test(lines[i]); i++) code.push(lines[i]);
      blocks.push(<pre key={blocks.length} className="log">{code.join('\n')}</pre>);
      continue;
    }
    if (!line.trim()) { flush(); continue; }
    const h = /^\s*(#{1,6})\s*(.*?)\s*#*\s*$/.exec(line);
    if (h && h[2]) {
      flush();
      const lvl = Math.min(6, h[1].length + 2); // ## -> h4: stays below the modal title
      const Tag = `h${lvl}` as 'h3';
      blocks.push(<Tag key={blocks.length} className="md-h">{inline(h[2], 'h' + blocks.length)}</Tag>);
      continue;
    }
    if (/^\s*([-*_])(\s*\1){2,}\s*$/.test(line)) { flush(); blocks.push(<hr key={blocks.length} />); continue; }
    const li = /^(\s*)([-*+]|\d+[.)])\s+(.*)$/.exec(line);
    if (li) {
      flushPara(); flushQuote();
      const ordered = /\d/.test(li[2]);
      if (list && list.ordered !== ordered && li[1].length === 0) flushList();
      if (!list) list = { ordered, items: [] };
      list.items.push({ depth: Math.min(4, Math.floor(li[1].length / 2)), text: li[3] });
      continue;
    }
    const q = /^\s*>\s?(.*)$/.exec(line);
    if (q) { flushPara(); flushList(); quote.push(q[1]); continue; }
    if (list && /^\s{2,}\S/.test(line)) { list.items[list.items.length - 1].text += ' ' + line.trim(); continue; }
    flushList(); flushQuote();
    para.push(line.trim());
  }
  flush();
  return <div className="md">{blocks}</div>;
}
