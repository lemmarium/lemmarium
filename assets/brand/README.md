# Lemmarium Brand Kit / 品牌视觉规范

<p align="center">
  <img src="lemmarium-icon.svg" alt="Lemmarium Icon" width="96" height="96" />
</p>

## 标志含义（The Turnstile `⊢`）

Lemmarium 与 LemmaScan 共享同一枚核心标志：在深蓝至天青的 135° 对角渐变圆角方形底板上，居中呈现一枚极简的白色 **`⊢`**（右十字架 / Turnstile，Unicode `U+22A2`）。

在数理逻辑与 **Lean 4** 依赖类型论中，$\Gamma \vdash P$ 表示「在上下文 $\Gamma$ 下，命题 $P$ 已被严格形式化证明」——这正是 Lemmarium 网络唯一的共识与信任锚点。

---

## 资产清单

| 文件 | 规格 / 用途 |
| :--- | :--- |
| [`lemmarium-icon.svg`](lemmarium-icon.svg) | 主标志矢量源（`512×512` 视图框，适用于 README、文档站、Favicon、浏览器、PPT） |
| [`lemmarium-icon-512.png`](lemmarium-icon-512.png) | 主标志高清透明 PNG（`512×512`，可直接上传为 GitHub Org/Repo 头像、X / Discord 头像） |
| [`lemmarium-icon-mono-dark.svg`](lemmarium-icon-mono-dark.svg) | 深色单色标志（`#0f172a` 底 + 白色 `⊢`，适用于浅色背景、黑白印刷） |
| [`lemmarium-icon-mono-light.svg`](lemmarium-icon-mono-light.svg) | 浅色单色标志（`#ffffff` 底 + 深墨色 `⊢`，适用于深色背景、暗色幻灯片） |
| [`lemmarium-lockup-dark.svg`](lemmarium-lockup-dark.svg) | 横版徽标 + 字标（深色背景专用，用于暗色文档页眉、演示文稿） |
| [`lemmarium-lockup-light.svg`](lemmarium-lockup-light.svg) | 横版徽标 + 字标（浅色背景专用，用于浅色文档页眉、印刷与海报） |
| [`lemmarium-social-preview.svg`](lemmarium-social-preview.svg) | GitHub 仓库社交分享卡片矢量源（`1280×640`） |
| [`lemmarium-social-preview.png`](lemmarium-social-preview.png) | GitHub Social Preview / OpenGraph 成品图（`1280×640`，可直接上传至 GitHub `Settings → Social preview`） |

---

## 色彩规范（Color Tokens）

| 角色 | 色值 | 用途 |
| :--- | :--- | :--- |
| **Brand Blue** | `#2563eb` | 品牌主渐变起点（135° 左上）、浅色主题强调色 |
| **Brand Cyan** | `#0ea5e9` | 品牌主渐变终点（135° 右下）、高亮链路与科技感强调 |
| **Accent Sky** | `#38bdf8` / `#60a5fa` | 深色模式交互高亮、徽标副标与证明依赖图节点 |
| **Verified Emerald** | `#34d399` | 已验真定理（`PROVED` / `0 sorry`）与在线节点状态 |
| **Deep Slate Canvas** | `#0b0f17` | LemmaScan 与 Lemmarium Docs 深色画布底色 |
| **Ink Slate** | `#0f172a` | 浅色主题主字标与单色反白底色 |

---

## 使用原则

- **保持比例与圆角**：主标志为 `1:1` 正方形、`25%` 圆角（`512` 基准下 `rx=128`），请勿拉伸变形或更改渐变角度（固定 `135°`，由 `#2563eb` 至 `#0ea5e9`）。
- **留白空间**：标志四周建议保留不少于图标宽度 `20%` 的安全留白区。
- **生态一致性**：主仓库（`lemmarium`）、文档门户（`site/`）、区块与证明浏览器（`lemmascan-web`）与协议规范仓库（`lemmarium-specs`）统一采用本套 `⊢` 品牌视觉体系。
