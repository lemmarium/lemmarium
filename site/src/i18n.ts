export type DocLang = 'zh' | 'en';

export const LANG_STORAGE_KEY = 'lemmarium-docs-lang';

export function getInitialLang(): DocLang {
  try {
    const query = new URLSearchParams(window.location.search).get('lang');
    if (query === 'zh' || query === 'en') return query;

    const hashQueryIdx = window.location.hash.indexOf('?');
    if (hashQueryIdx >= 0) {
      const hashLang = new URLSearchParams(window.location.hash.slice(hashQueryIdx + 1)).get('lang');
      if (hashLang === 'zh' || hashLang === 'en') return hashLang;
    }

    const saved = window.localStorage.getItem(LANG_STORAGE_KEY);
    if (saved === 'zh' || saved === 'en') return saved;
  } catch {
    // ignore storage restriction
  }

  if (typeof navigator !== 'undefined' && typeof navigator.language === 'string') {
    return /^zh\b/i.test(navigator.language) ? 'zh' : 'en';
  }
  return 'zh';
}

export interface UiText {
  pageTitleSuffix: string;
  mobileNavLabel: string;
  sidebarNavLabel: string;
  searchPlaceholder: string;
  themeToLight: string;
  themeToDark: string;
  themeAria: string;
  langSwitchTitle: string;
  langSwitchAria: string;
  copiedFull: string;
  viewSource: string;
  skillNameLabel: string;
  skillPathLabel: string;
  pagerAria: string;
  prevPage: string;
  nextPage: string;
  footerTagline: string;
  tocTitle: string;
  tocAria: string;
  searchDialogAria: string;
  searchModalPlaceholder: string;
  searchEmptyPrompt: string;
  searchNoResults: (query: string) => string;
  codeCopy: string;
  codeCopied: string;
  headingAnchorAria: string;
}

export const UI_TEXT: Record<DocLang, UiText> = {
  zh: {
    pageTitleSuffix: 'Lemmarium Docs',
    mobileNavLabel: '展开目录',
    sidebarNavLabel: '文档导航',
    searchPlaceholder: '搜索文档、命令、参数…',
    themeToLight: '切换浅色阅读模式',
    themeToDark: '切换深色模式',
    themeAria: '切换明暗主题',
    langSwitchTitle: 'Switch to English',
    langSwitchAria: '切换语言 / Switch language',
    copiedFull: '已复制原文 ✓',
    viewSource: '查看源文件 ↗',
    skillNameLabel: 'Skill 标识',
    skillPathLabel: '仓库路径',
    pagerAria: '上下篇导航',
    prevPage: '← 上一篇',
    nextPage: '下一篇 →',
    footerTagline: '去中心化形式化数学证明网络',
    tocTitle: '本页目录',
    tocAria: '本页目录',
    searchDialogAria: '站内全文搜索',
    searchModalPlaceholder:
      '输入关键词（例如 lemmarium-node init、lemmarium-genesis、doctor、bond、PROP_ONLY、31415）…',
    searchEmptyPrompt:
      '输入任意协议术语、CLI 子命令、报错码或运维步骤即可全站检索（含技术白皮书与两份 Agent Skills）。',
    searchNoResults: (query) => `未找到匹配「${query}」的文档片段。`,
    codeCopy: '复制',
    codeCopied: '已复制 ✓',
    headingAnchorAria: '锚点',
  },
  en: {
    pageTitleSuffix: 'Lemmarium Docs',
    mobileNavLabel: 'Toggle navigation',
    sidebarNavLabel: 'Documentation navigation',
    searchPlaceholder: 'Search docs, commands, flags…',
    themeToLight: 'Switch to light theme',
    themeToDark: 'Switch to dark theme',
    themeAria: 'Toggle color theme',
    langSwitchTitle: '切换到中文',
    langSwitchAria: 'Switch language / 切换语言',
    copiedFull: 'Copied Markdown ✓',
    viewSource: 'View Source ↗',
    skillNameLabel: 'Skill ID',
    skillPathLabel: 'Repository Path',
    pagerAria: 'Page navigation',
    prevPage: '← Previous',
    nextPage: 'Next →',
    footerTagline: 'Decentralized Formal Mathematics Network',
    tocTitle: 'On This Page',
    tocAria: 'Table of contents',
    searchDialogAria: 'Search documentation',
    searchModalPlaceholder:
      'Search keywords (e.g. lemmarium-node init, lemmarium-genesis, doctor, bond, PROP_ONLY, 31415)…',
    searchEmptyPrompt:
      'Search any protocol term, CLI subcommand, reject code, or ops procedure across all guides, whitepaper, and Agent Skills.',
    searchNoResults: (query) => `No documentation matches found for "${query}".`,
    codeCopy: 'Copy',
    codeCopied: 'Copied ✓',
    headingAnchorAria: 'Anchor link',
  },
};
