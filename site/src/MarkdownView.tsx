import { useEffect, useRef } from 'react';
import type { RenderedMarkdown } from './markdown';

interface MarkdownViewProps {
  rendered: RenderedMarkdown;
  theme: 'dark' | 'light';
  copyLabel: string;
  copiedLabel: string;
  onNavigateRoute: (route: string) => void;
}

let mermaidRenderSeq = 0;

export function MarkdownView({
  rendered,
  theme,
  copyLabel,
  copiedLabel,
  onNavigateRoute,
}: MarkdownViewProps) {
  const containerRef = useRef<HTMLDivElement>(null);

  // Render Mermaid diagrams lazily whenever HTML or theme changes
  useEffect(() => {
    const root = containerRef.current;
    if (!root || !rendered.hasMermaid) return;

    let cancelled = false;
    const hosts = Array.from(root.querySelectorAll<HTMLElement>('.mermaid-host'));
    if (hosts.length === 0) return;

    void (async () => {
      try {
        const mod = await import('mermaid');
        const mermaid = mod.default;
        mermaid.initialize({
          startOnLoad: false,
          securityLevel: 'loose',
          theme: theme === 'dark' ? 'dark' : 'default',
          fontFamily: "'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif",
          flowchart: { curve: 'basis', htmlLabels: true },
        });

        for (const host of hosts) {
          if (cancelled) return;
          const src = host.dataset.mermaid || '';
          if (!src.trim()) continue;
          const uid = `lmr-mermaid-${++mermaidRenderSeq}`;
          try {
            const { svg } = await mermaid.render(uid, src);
            if (!cancelled) {
              host.innerHTML = svg;
            }
          } catch {
            // Keep readable code fallback on parse error
          }
        }
      } catch {
        // Fallback pre stays visible
      }
    })();

    return () => {
      cancelled = true;
    };
  }, [rendered, theme]);

  // Delegated click handler for copy-code buttons, in-page #anchors, and SPA #/routes
  useEffect(() => {
    const root = containerRef.current;
    if (!root) return;

    const handleClick = (ev: MouseEvent) => {
      const target = ev.target as HTMLElement | null;
      if (!target) return;

      const copyBtn = target.closest<HTMLButtonElement>('button[data-copy-code]');
      if (copyBtn) {
        const codeEl = copyBtn.closest('.code-block')?.querySelector('pre code');
        const text = codeEl?.textContent ?? '';
        if (text && navigator.clipboard) {
          void navigator.clipboard.writeText(text).then(() => {
            copyBtn.textContent = copiedLabel;
            copyBtn.classList.add('copied');
            window.setTimeout(() => {
              copyBtn.textContent = copyLabel;
              copyBtn.classList.remove('copied');
            }, 1600);
          });
        }
        return;
      }

      const anchor = target.closest<HTMLAnchorElement>('a');
      if (!anchor) return;

      const inPageId = anchor.dataset.inpageAnchor;
      if (inPageId) {
        ev.preventDefault();
        const el = document.getElementById(decodeURIComponent(inPageId));
        if (el) {
          el.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
        return;
      }

      const href = anchor.getAttribute('href') || '';
      if (href.startsWith('#/')) {
        ev.preventDefault();
        onNavigateRoute(href.slice(1));
      } else if (href.startsWith('#') && href.length > 1) {
        ev.preventDefault();
        const el = document.getElementById(decodeURIComponent(href.slice(1)));
        if (el) {
          el.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
      }
    };

    root.addEventListener('click', handleClick);
    return () => root.removeEventListener('click', handleClick);
  }, [copyLabel, copiedLabel, onNavigateRoute]);

  return (
    <article
      ref={containerRef}
      className="prose"
      dangerouslySetInnerHTML={{ __html: rendered.html }}
    />
  );
}
