import overviewMd from './content/01-overview.md?raw';
import architectureMd from './content/02-architecture.md?raw';
import researcherMd from './content/03-researcher-guide.md?raw';
import operatorMd from './content/04-operator-guide.md?raw';
import explorerMd from './content/05-explorer-guide.md?raw';
import skillsGuideMd from './content/06-skills-guide.md?raw';
import specsIndexMd from './content/07-specs-index.md?raw';
import whitepaperMd from '../../docs/WHITEPAPER.md?raw';
import cliSkillMd from '../../skills/lemmarium-cli/SKILL.md?raw';
import operatorSkillMd from '../../skills/lemmarium-operator/SKILL.md?raw';

export interface DocPage {
  id: string;
  route: string;
  group: string;
  title: string;
  shortTitle: string;
  description: string;
  rawMarkdown: string;
  copyLabel?: string;
  sourcePath?: string;
  badge?: string;
}

export const DOC_PAGES: DocPage[] = [
  {
    id: 'overview',
    route: '/',
    group: '概览与原理',
    title: '项目总览',
    shortTitle: '项目总览',
    description: 'Lemmarium 协议核心定位、角色入口与 v1.0.0-rc.17 关键参数总览',
    rawMarkdown: overviewMd,
  },
  {
    id: 'architecture',
    route: '/architecture',
    group: '概览与原理',
    title: '架构与原理解读',
    shortTitle: '架构与原理',
    description: '证明无关性、快慢双轨共识、16 层目标树、6 GiB 沙盒与零 ZK 归档图解',
    rawMarkdown: architectureMd,
  },
  {
    id: 'whitepaper',
    route: '/whitepaper',
    group: '概览与原理',
    title: '技术白皮书',
    shortTitle: '技术白皮书 (全文)',
    description: 'Lemmarium v1.0.0-rc.17 完整中文技术白皮书（与仓库 docs/WHITEPAPER.md 实时同步）',
    rawMarkdown: whitepaperMd,
    copyLabel: '复制白皮书 Markdown',
    sourcePath: 'docs/WHITEPAPER.md',
    badge: 'v1.0.0-rc.17',
  },
  {
    id: 'researcher',
    route: '/guide/researcher',
    group: '使用与运维手册',
    title: '研究员与 AI Prover 手册',
    shortTitle: '研究员与 Prover 手册',
    description: '钱包、零信任 catalog.sqlite、Lean 4.36.0 PROP_ONLY、shake/check、防抢跑结题与排障',
    rawMarkdown: researcherMd,
  },
  {
    id: 'operator',
    route: '/guide/operator',
    group: '使用与运维手册',
    title: '节点运维与质押手册',
    shortTitle: '节点运维与质押手册',
    description: '8 GiB 服务器部署、471.8 MiB 底座安装、doctor 基准、冷热质押与零停机迁机',
    rawMarkdown: operatorMd,
  },
  {
    id: 'explorer',
    route: '/guide/explorer',
    group: '使用与运维手册',
    title: 'LemmaScan 浏览器与监控',
    shortTitle: 'LemmaScan 与监控',
    description: 'Prometheus 告警、无头索引 API Sidecar lemmascan、Caddy 反代与静态前端托管',
    rawMarkdown: explorerMd,
  },
  {
    id: 'skills',
    route: '/skills',
    group: 'AI Agent Skills',
    title: 'Agent Skills 接入指南',
    shortTitle: 'Skills 接入指南',
    description: '如何把两套模块化 SKILL.md 接入 Claude Code / Codex / Cursor / OpenClaw',
    rawMarkdown: skillsGuideMd,
  },
  {
    id: 'skill-cli',
    route: '/skills/cli',
    group: 'AI Agent Skills',
    title: 'lemmarium-cli Skill',
    shortTitle: 'lemmarium-cli',
    description: '研究员、钱包与自主 Lean 4.36.0 定理证明 Agent 技能源文件',
    rawMarkdown: cliSkillMd,
    copyLabel: '复制完整 SKILL.md',
    sourcePath: 'skills/lemmarium-cli/SKILL.md',
    badge: 'SKILL',
  },
  {
    id: 'skill-operator',
    route: '/skills/operator',
    group: 'AI Agent Skills',
    title: 'lemmarium-operator Skill',
    shortTitle: 'lemmarium-operator',
    description: '验证节点与 Archive DA 运维 Agent 技能源文件',
    rawMarkdown: operatorSkillMd,
    copyLabel: '复制完整 SKILL.md',
    sourcePath: 'skills/lemmarium-operator/SKILL.md',
    badge: 'SKILL',
  },
  {
    id: 'specs',
    route: '/specs',
    group: '协议规范参考',
    title: '规范索引与形式化验证',
    shortTitle: 'SPEC-01..05 与形式化库',
    description: '五份核心规范、97 条 0-sorry Lean 形式化证明库、锁定黄金向量与实机基准',
    rawMarkdown: specsIndexMd,
    sourcePath: 'specs/README.md',
  },
];

export const DOC_GROUPS: { name: string; pages: DocPage[] }[] = (() => {
  const map = new Map<string, DocPage[]>();
  for (const page of DOC_PAGES) {
    const arr = map.get(page.group) ?? [];
    arr.push(page);
    map.set(page.group, arr);
  }
  return Array.from(map.entries()).map(([name, pages]) => ({ name, pages }));
})();

export function findDocByRoute(route: string): DocPage {
  const normalized = route.replace(/\/+$/, '') || '/';
  return DOC_PAGES.find((p) => p.route === normalized) ?? DOC_PAGES[0];
}

export function stripYamlFrontmatter(md: string): { frontmatter: Record<string, string>; body: string } {
  const match = md.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n/);
  if (!match) return { frontmatter: {}, body: md };
  const frontmatter: Record<string, string> = {};
  for (const line of match[1].split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx > 0) {
      const k = line.slice(0, idx).trim();
      const v = line.slice(idx + 1).trim();
      if (k) frontmatter[k] = v;
    }
  }
  return { frontmatter, body: md.slice(match[0].length) };
}

export interface SearchHit {
  page: DocPage;
  snippet: string;
  score: number;
}

export function searchDocs(query: string): SearchHit[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];
  const terms = q.split(/\s+/).filter(Boolean);
  const hits: SearchHit[] = [];

  for (const page of DOC_PAGES) {
    const { body } = stripYamlFrontmatter(page.rawMarkdown);
    const plain = body
      .replace(/```[\s\S]*?```/g, ' ')
      .replace(/[#>*`[\]()|_]/g, ' ')
      .replace(/\s+/g, ' ');
    const hayTitle = `${page.title} ${page.shortTitle} ${page.description}`.toLowerCase();
    const hayBody = plain.toLowerCase();

    if (!terms.every((t) => hayTitle.includes(t) || hayBody.includes(t))) {
      continue;
    }

    let score = 0;
    for (const t of terms) {
      if (hayTitle.includes(t)) score += 10;
      if (hayBody.includes(t)) score += 2;
    }

    const firstIdx = hayBody.indexOf(terms[0]);
    let snippet = page.description;
    if (firstIdx >= 0) {
      const start = Math.max(0, firstIdx - 48);
      const end = Math.min(plain.length, firstIdx + 120);
      snippet = (start > 0 ? '…' : '') + plain.slice(start, end).trim() + (end < plain.length ? '…' : '');
    }

    hits.push({ page, snippet, score });
  }

  return hits.sort((a, b) => b.score - a.score).slice(0, 12);
}
