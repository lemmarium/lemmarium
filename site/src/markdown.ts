import katex from 'katex';
import { Marked } from 'marked';

export interface TocHeading {
  id: string;
  text: string;
  level: number;
}

export interface RenderedMarkdown {
  html: string;
  headings: TocHeading[];
  hasMermaid: boolean;
}

const REPO_URL = (import.meta.env.VITE_REPO_URL || '').replace(/\/+$/, '');

export function getRepoFileUrl(relPath: string): string | null {
  if (!REPO_URL) return null;
  const clean = relPath.replace(/^(\.\.\/)+/, '').replace(/^\.\//, '').replace(/^\/+/, '');
  return `${REPO_URL}/blob/main/${clean}`;
}

export function getRepoBaseUrl(): string | null {
  return REPO_URL || null;
}

function githubSlug(rawText: string): string {
  const plain = rawText
    .replace(/<[^>]+>/g, '')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/\*([^*]+)\*/g, '$1')
    .trim()
    .toLowerCase();

  return plain
    .replace(/[^\p{L}\p{N}\s-]/gu, '')
    .replace(/\s/g, '-');
}

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderKatexSafe(tex: string, displayMode: boolean): string {
  try {
    return katex.renderToString(tex.trim(), {
      displayMode,
      throwOnError: false,
      strict: 'ignore',
    });
  } catch {
    return `<code>${escapeHtml(tex)}</code>`;
  }
}

function resolveDocHref(href: string): { href: string; external: boolean } {
  if (!href) return { href: '#', external: false };
  if (/^https?:\/\//i.test(href)) {
    return { href, external: true };
  }
  if (href.startsWith('#/')) {
    return { href, external: false };
  }
  if (href.startsWith('#')) {
    // In-page anchor link: handled cleanly by MarkdownView click interceptor
    return { href, external: false };
  }

  // Normalize repository-relative markdown/file paths (e.g. ../specs/experiment.md, specs/SPEC-01-PROTOCOL.md)
  const normalized = href.replace(/^(\.\.\/)+/, '').replace(/^\.\//, '');
  if (normalized === 'docs/WHITEPAPER.md' || normalized === 'docs/WHITEPAPER.en.md') {
    return { href: '#/whitepaper', external: false };
  }
  if (normalized === 'skills/lemmarium-cli/SKILL.md') {
    return { href: '#/skills/cli', external: false };
  }
  if (normalized === 'skills/lemmarium-operator/SKILL.md') {
    return { href: '#/skills/operator', external: false };
  }

  const repoFileUrl = getRepoFileUrl(normalized);
  if (repoFileUrl) {
    return { href: repoFileUrl, external: true };
  }

  if (normalized.startsWith('specs/')) {
    return { href: '#/specs', external: false };
  }
  if (normalized.startsWith('skills/')) {
    return { href: '#/skills', external: false };
  }
  return { href, external: false };
}

export interface RenderMarkdownOptions {
  copyLabel?: string;
  anchorAriaLabel?: string;
}

export function renderMarkdown(raw: string, options: RenderMarkdownOptions = {}): RenderedMarkdown {
  const copyLabel = options.copyLabel ?? '复制';
  const anchorAriaLabel = options.anchorAriaLabel ?? '锚点';
  const codeTokens: string[] = [];
  const mathTokens: string[] = [];

  // 1. Protect fenced code blocks first so shell variables ($RPC, $WALLET) are NEVER parsed as math
  let working = raw.replace(/(^|\r?\n)(```[\s\S]*?\r?\n```[ \t]*(?=\r?\n|$))/g, (_m, lead: string, block: string) => {
    const idx = codeTokens.length;
    codeTokens.push(block);
    return `${lead}@@LMRCODE${idx}@@`;
  });

  // 2. Protect inline code spans
  working = working.replace(/(`[^`\r\n]+`)/g, (span: string) => {
    const idx = codeTokens.length;
    codeTokens.push(span);
    return `@@LMRCODE${idx}@@`;
  });

  // 3. Extract & pre-render display math $$...$$
  working = working.replace(/\$\$([\s\S]+?)\$\$/g, (_m, tex: string) => {
    const idx = mathTokens.length;
    mathTokens.push(`<div class="math-block">${renderKatexSafe(tex, true)}</div>`);
    return `@@LMRMATH${idx}@@`;
  });

  // 4. Extract & pre-render inline math $...$ (strict non-whitespace edges, single-line)
  working = working.replace(/(^|[^\\$])\$([^\s$\r\n](?:[^$\r\n]*?[^\s$\r\n])?)\$(?!\d)/g, (_m, pre: string, tex: string) => {
    const idx = mathTokens.length;
    mathTokens.push(`<span class="math-inline">${renderKatexSafe(tex, false)}</span>`);
    return `${pre}@@LMRMATH${idx}@@`;
  });

  // 5. Restore protected code blocks before Marked parsing
  working = working.replace(/@@LMRCODE(\d+)@@/g, (_m, idxStr: string) => codeTokens[Number(idxStr)] ?? '');

  const headings: TocHeading[] = [];
  const slugCounts = new Map<string, number>();
  let hasMermaid = false;

  const marked = new Marked({ gfm: true, breaks: false });

  marked.use({
    tokenizer: {
      // Only allow double-tilde ~~strikethrough~~ so single '~' approximations (e.g. ~10 分钟) never strike through text
      del(src: string) {
        const cap = /^~~(?=\S)([\s\S]*?\S)~~(?!~)/.exec(src);
        if (cap) {
          return {
            type: 'del',
            raw: cap[0],
            text: cap[1],
            tokens: this.lexer.inlineTokens(cap[1]),
          };
        }
        return undefined;
      },
    },
    renderer: {
      heading({ tokens, depth }) {
        const innerHtml = this.parser.parseInline(tokens);
        const plainText = innerHtml.replace(/<[^>]+>/g, '').trim();
        const baseSlug = githubSlug(plainText) || `section-${headings.length + 1}`;
        const seen = slugCounts.get(baseSlug) ?? 0;
        slugCounts.set(baseSlug, seen + 1);
        const id = seen === 0 ? baseSlug : `${baseSlug}-${seen}`;

        if (depth >= 2 && depth <= 3) {
          headings.push({ id, text: plainText, level: depth });
        }
        return `<h${depth} id="${escapeHtml(id)}"><a class="heading-anchor" href="#${escapeHtml(id)}" aria-label="${escapeHtml(anchorAriaLabel)}">#</a>${innerHtml}</h${depth}>\n`;
      },
      code({ text, lang }) {
        const language = (lang || '').trim().toLowerCase();
        if (language === 'mermaid') {
          hasMermaid = true;
          return `<div class="mermaid-host" data-mermaid="${escapeHtml(text)}"><pre class="mermaid-fallback">${escapeHtml(text)}</pre></div>\n`;
        }
        const badge = language ? `<span class="code-lang">${escapeHtml(language)}</span>` : '<span></span>';
        return `<div class="code-block"><div class="code-block-bar">${badge}<button type="button" class="code-copy-btn" data-copy-code="1">${escapeHtml(copyLabel)}</button></div><pre><code class="language-${escapeHtml(language || 'text')}">${escapeHtml(text)}</code></pre></div>\n`;
      },
      link({ href, title, tokens }) {
        const text = this.parser.parseInline(tokens);
        const resolved = resolveDocHref(href || '');
        const titleAttr = title ? ` title="${escapeHtml(title)}"` : '';
        if (resolved.external) {
          return `<a href="${escapeHtml(resolved.href)}" target="_blank" rel="noopener noreferrer"${titleAttr}>${text}</a>`;
        }
        if (resolved.href.startsWith('#') && !resolved.href.startsWith('#/')) {
          return `<a href="${escapeHtml(resolved.href)}" data-inpage-anchor="${escapeHtml(resolved.href.slice(1))}"${titleAttr}>${text}</a>`;
        }
        return `<a href="${escapeHtml(resolved.href)}"${titleAttr}>${text}</a>`;
      },
      table(token) {
        const headerCells = token.header
          .map((cell, i) => {
            const align = token.align[i] ? ` style="text-align:${token.align[i]}"` : '';
            return `<th${align}>${this.parser.parseInline(cell.tokens)}</th>`;
          })
          .join('');
        const bodyRows = token.rows
          .map((row) => {
            const cells = row
              .map((cell, i) => {
                const align = token.align[i] ? ` style="text-align:${token.align[i]}"` : '';
                return `<td${align}>${this.parser.parseInline(cell.tokens)}</td>`;
              })
              .join('');
            return `<tr>${cells}</tr>`;
          })
          .join('');
        return `<div class="table-wrap"><table><thead><tr>${headerCells}</tr></thead><tbody>${bodyRows}</tbody></table></div>\n`;
      },
    },
  });

  let html = marked.parse(working) as string;

  // 6. Restore KaTeX HTML tokens cleanly
  html = html.replace(/@@LMRMATH(\d+)@@/g, (_m, idxStr: string) => mathTokens[Number(idxStr)] ?? '');

  return { html, headings, hasMermaid };
}
