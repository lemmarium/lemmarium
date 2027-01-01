import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  DOC_GROUPS,
  DOC_PAGES,
  findDocByRoute,
  searchDocs,
  stripYamlFrontmatter,
} from './docs';
import { getRepoBaseUrl, getRepoFileUrl, renderMarkdown } from './markdown';
import { MarkdownView } from './MarkdownView';

function readHashRoute(): string {
  const raw = window.location.hash || '#/';
  if (raw.startsWith('#/')) {
    return raw.slice(1).split('?')[0] || '/';
  }
  return '/';
}

function getInitialTheme(): 'dark' | 'light' {
  try {
    const saved = window.localStorage.getItem('lemmarium-docs-theme');
    if (saved === 'light' || saved === 'dark') return saved;
  } catch {
    // ignore storage restriction
  }
  return 'dark';
}

export function App() {
  const [route, setRoute] = useState<string>(readHashRoute);
  const [theme, setTheme] = useState<'dark' | 'light'>(getInitialTheme);
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [activeHeadingId, setActiveHeadingId] = useState<string>('');
  const [copiedFull, setCopiedFull] = useState(false);
  const searchInputRef = useRef<HTMLInputElement>(null);

  const activeDoc = useMemo(() => findDocByRoute(route), [route]);
  const docIndex = useMemo(() => DOC_PAGES.findIndex((p) => p.id === activeDoc.id), [activeDoc]);
  const prevDoc = docIndex > 0 ? DOC_PAGES[docIndex - 1] : null;
  const nextDoc = docIndex < DOC_PAGES.length - 1 ? DOC_PAGES[docIndex + 1] : null;

  const { frontmatter, body } = useMemo(
    () => stripYamlFrontmatter(activeDoc.rawMarkdown),
    [activeDoc.rawMarkdown],
  );
  const rendered = useMemo(() => renderMarkdown(body), [body]);
  const searchHits = useMemo(() => searchDocs(searchQuery), [searchQuery]);
  const repoBaseUrl = getRepoBaseUrl();
  const activeSourceUrl = activeDoc.sourcePath ? getRepoFileUrl(activeDoc.sourcePath) : null;

  const navigateRoute = useCallback((nextRoute: string) => {
    const normalized = nextRoute.startsWith('/') ? nextRoute : `/${nextRoute}`;
    window.location.hash = `#${normalized}`;
    setRoute(normalized);
    setMobileNavOpen(false);
    setSearchOpen(false);
    window.scrollTo({ top: 0, behavior: 'auto' });
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      window.localStorage.setItem('lemmarium-docs-theme', theme);
    } catch {
      // ignore
    }
  }, [theme]);

  useEffect(() => {
    document.title = `${activeDoc.title} — Lemmarium Docs`;
  }, [activeDoc]);

  useEffect(() => {
    const onHashChange = () => {
      setRoute(readHashRoute());
      window.scrollTo({ top: 0, behavior: 'auto' });
    };
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  // Keyboard shortcuts: Ctrl+K / Cmd+K or `/` opens search, Escape closes modals
  useEffect(() => {
    const onKeyDown = (ev: KeyboardEvent) => {
      if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === 'k') {
        ev.preventDefault();
        setSearchOpen((prev) => !prev);
      } else if (
        ev.key === '/' &&
        !searchOpen &&
        !(ev.target instanceof HTMLInputElement) &&
        !(ev.target instanceof HTMLTextAreaElement)
      ) {
        ev.preventDefault();
        setSearchOpen(true);
      } else if (ev.key === 'Escape') {
        setSearchOpen(false);
        setMobileNavOpen(false);
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [searchOpen]);

  useEffect(() => {
    if (searchOpen) {
      window.setTimeout(() => searchInputRef.current?.focus(), 20);
    } else {
      setSearchQuery('');
    }
  }, [searchOpen]);

  // Track active TOC heading while scrolling
  useEffect(() => {
    if (rendered.headings.length === 0) {
      setActiveHeadingId('');
      return;
    }
    setActiveHeadingId(rendered.headings[0].id);

    const elements = rendered.headings
      .map((h) => document.getElementById(h.id))
      .filter((el): el is HTMLElement => el !== null);

    if (elements.length === 0 || typeof IntersectionObserver === 'undefined') return;

    const observer = new IntersectionObserver(
      (entries) => {
        const visible = entries.find((e) => e.isIntersecting);
        if (visible?.target.id) {
          setActiveHeadingId(visible.target.id);
        }
      },
      { rootMargin: '-80px 0px -70% 0px', threshold: 0.01 },
    );

    for (const el of elements) observer.observe(el);
    return () => observer.disconnect();
  }, [rendered]);

  const handleCopyFullMarkdown = () => {
    if (!navigator.clipboard) return;
    void navigator.clipboard.writeText(activeDoc.rawMarkdown).then(() => {
      setCopiedFull(true);
      window.setTimeout(() => setCopiedFull(false), 1800);
    });
  };

  return (
    <div className="docs-app">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="topbar-left">
            <button
              type="button"
              className="icon-btn mobile-only"
              aria-label="展开目录"
              onClick={() => setMobileNavOpen((v) => !v)}
            >
              ☰
            </button>
            <a
              className="brand"
              href="#/"
              onClick={(e) => {
                e.preventDefault();
                navigateRoute('/');
              }}
            >
              <span className="brand-glyph" aria-hidden="true">
                <svg viewBox="0 0 512 512" width="30" height="30" fill="none">
                  <path
                    d="M188 134V378M188 256H366"
                    stroke="currentColor"
                    strokeWidth="50"
                    strokeLinecap="round"
                    strokeLinejoin="round"
                  />
                </svg>
              </span>
              <span className="brand-text">
                <span className="brand-name">Lemmarium</span>
                <span className="brand-sub">Docs</span>
              </span>
            </a>
            <span className="version-pill">v1.0.0-rc.17</span>
          </div>

          <div className="topbar-right">
            <button
              type="button"
              className="search-trigger"
              onClick={() => setSearchOpen(true)}
            >
              <span className="search-icon" aria-hidden="true">
                ⌕
              </span>
              <span className="search-placeholder">搜索文档、命令、参数…</span>
              <kbd className="kbd">Ctrl K</kbd>
            </button>

            <button
              type="button"
              className="icon-btn"
              title={theme === 'dark' ? '切换浅色阅读模式' : '切换深色模式'}
              aria-label="切换明暗主题"
              onClick={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
            >
              {theme === 'dark' ? '☀' : '☾'}
            </button>

            {repoBaseUrl && (
              <a
                className="repo-link"
                href={repoBaseUrl}
                target="_blank"
                rel="noopener noreferrer"
              >
                GitHub ↗
              </a>
            )}
          </div>
        </div>
      </header>

      <div className="layout">
        {mobileNavOpen && (
          <div
            className="sidebar-backdrop"
            onClick={() => setMobileNavOpen(false)}
            aria-hidden="true"
          />
        )}

        <aside className={`sidebar ${mobileNavOpen ? 'open' : ''}`} aria-label="文档导航">
          <nav className="sidebar-nav">
            {DOC_GROUPS.map((group) => (
              <div className="nav-group" key={group.name}>
                <div className="nav-group-title">{group.name}</div>
                <ul className="nav-list">
                  {group.pages.map((page) => {
                    const isActive = page.id === activeDoc.id;
                    return (
                      <li key={page.id}>
                        <a
                          href={`#${page.route}`}
                          className={`nav-link ${isActive ? 'active' : ''}`}
                          onClick={(e) => {
                            e.preventDefault();
                            navigateRoute(page.route);
                          }}
                        >
                          <span>{page.shortTitle}</span>
                          {page.badge && <span className="nav-badge">{page.badge}</span>}
                        </a>
                      </li>
                    );
                  })}
                </ul>
              </div>
            ))}
          </nav>
        </aside>

        <main className="content-area">
          <div className="doc-toolbar">
            <div className="breadcrumb">
              <span>{activeDoc.group}</span>
              <span className="breadcrumb-sep">/</span>
              <span className="breadcrumb-current">{activeDoc.title}</span>
            </div>
            <div className="doc-actions">
              {activeDoc.copyLabel && (
                <button
                  type="button"
                  className={`action-btn primary ${copiedFull ? 'copied' : ''}`}
                  onClick={handleCopyFullMarkdown}
                >
                  {copiedFull ? '已复制原文 ✓' : activeDoc.copyLabel}
                </button>
              )}
              {activeSourceUrl && (
                <a
                  className="action-btn"
                  href={activeSourceUrl}
                  target="_blank"
                  rel="noopener noreferrer"
                >
                  查看源文件 ↗
                </a>
              )}
            </div>
          </div>

          {frontmatter.name && (
            <div className="skill-meta-card">
              <div className="skill-meta-row">
                <span className="skill-meta-label">Skill 标识</span>
                <code>{frontmatter.name}</code>
                {activeDoc.sourcePath && (
                  <>
                    <span className="skill-meta-label">仓库路径</span>
                    <code>{activeDoc.sourcePath}</code>
                  </>
                )}
              </div>
              {frontmatter.description && (
                <p className="skill-meta-desc">{frontmatter.description}</p>
              )}
            </div>
          )}

          <MarkdownView
            rendered={rendered}
            theme={theme}
            onNavigateRoute={navigateRoute}
          />

          <nav className="doc-pager" aria-label="上下篇导航">
            {prevDoc ? (
              <a
                className="pager-card"
                href={`#${prevDoc.route}`}
                onClick={(e) => {
                  e.preventDefault();
                  navigateRoute(prevDoc.route);
                }}
              >
                <span className="pager-dir">← 上一篇</span>
                <span className="pager-title">{prevDoc.title}</span>
              </a>
            ) : (
              <div />
            )}
            {nextDoc && (
              <a
                className="pager-card next"
                href={`#${nextDoc.route}`}
                onClick={(e) => {
                  e.preventDefault();
                  navigateRoute(nextDoc.route);
                }}
              >
                <span className="pager-dir">下一篇 →</span>
                <span className="pager-title">{nextDoc.title}</span>
              </a>
            )}
          </nav>

          <footer className="doc-footer">
            <span>
              <strong>⊢ Lemmarium</strong> · 去中心化形式化数学证明网络（Lean 4.36.0 ·
              v1.0.0-rc.17）
            </span>
            <span>Dual-licensed Apache-2.0 OR MIT</span>
          </footer>
        </main>

        <aside className="toc" aria-label="本页目录">
          {rendered.headings.length > 0 && (
            <div className="toc-inner">
              <div className="toc-title">本页目录</div>
              <ul className="toc-list">
                {rendered.headings.map((h) => (
                  <li key={h.id} className={`toc-item level-${h.level}`}>
                    <a
                      href={`#${h.id}`}
                      className={activeHeadingId === h.id ? 'active' : ''}
                      onClick={(e) => {
                        e.preventDefault();
                        const el = document.getElementById(h.id);
                        if (el) {
                          el.scrollIntoView({ behavior: 'smooth', block: 'start' });
                          setActiveHeadingId(h.id);
                        }
                      }}
                    >
                      {h.text}
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          )}
        </aside>
      </div>

      {searchOpen && (
        <div
          className="modal-backdrop"
          onClick={() => setSearchOpen(false)}
          role="dialog"
          aria-modal="true"
          aria-label="站内全文搜索"
        >
          <div className="search-modal" onClick={(e) => e.stopPropagation()}>
            <div className="search-modal-head">
              <span className="search-icon" aria-hidden="true">
                ⌕
              </span>
              <input
                ref={searchInputRef}
                type="search"
                className="search-modal-input"
                placeholder="输入关键词（例如 lemmarium-node init、lemmarium-genesis、doctor、bond、PROP_ONLY、31415）…"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
              />
              <button
                type="button"
                className="kbd-btn"
                onClick={() => setSearchOpen(false)}
              >
                ESC
              </button>
            </div>
            <div className="search-results">
              {!searchQuery.trim() ? (
                <div className="search-empty">
                  输入任意协议术语、CLI 子命令、报错码或运维步骤即可全站检索（含技术白皮书与两份 Agent Skills）。
                </div>
              ) : searchHits.length === 0 ? (
                <div className="search-empty">未找到匹配「{searchQuery}」的文档片段。</div>
              ) : (
                searchHits.map((hit) => (
                  <button
                    key={hit.page.id}
                    type="button"
                    className="search-hit"
                    onClick={() => navigateRoute(hit.page.route)}
                  >
                    <div className="search-hit-top">
                      <span className="search-hit-title">{hit.page.title}</span>
                      <span className="search-hit-group">{hit.page.group}</span>
                    </div>
                    <div className="search-hit-snippet">{hit.snippet}</div>
                  </button>
                ))
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
