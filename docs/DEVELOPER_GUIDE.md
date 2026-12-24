# CorspiiIME 扩展开发文档（Developer Guide）

本文档介绍如何为 **CorspiiIME（心宿输入法）** 开发、测试和发布社区扩展，同时确保用户的设备安全、隐私合规，并与核心闭源引擎严格隔离。

---

## 1. 架构与安全隔离边界（Architecture & Isolation）

CorspiiIME 扩展系统采用 **「纯声明式契约 + 宿主沙箱执行」** 架构：

- **零二进制 / 零脚本执行**：所有扩展必须是纯 UTF-8 声明式数据/配置文件（`.ini` / `.txt` / `.json`），禁止包含任何 `.dll`、`.exe`、`.ps1`、`.bat`、`.js`、`.py` 或压缩包。
- **与闭源核心完全解耦**：扩展仅依赖本仓库公开的 JSON Schema 与文本格式规范，**不访问也不需要** CorspiiIME 闭源引擎、内部 FFI 头文件、词库模型权重或签名私钥。
- **完整性校验**：输入法从 GitHub / jsDelivr CDN 下载扩展后，必须严格校验 `registry.json` 中的 `SHA-256` 摘要，校验失败将立即丢弃文件。
- **隐私保护**：在隐私/无痕窗口、密码框或系统敏感输入场景下，所有涉及联网的扩展能力（如边写边译）由输入法宿主强制自动禁用。

---

## 2. 目录结构规范

每个扩展在仓库的 `extensions/<id>/` 目录下独立存放，仅允许以下文件：

```text
extensions/
  └── your-extension-id/
        ├── manifest.json     # 必填：扩展元数据（严格校验）
        ├── <entry>           # 必填：扩展载荷文件（随 category 而定）
        └── README.md         # 可选：扩展详细说明与效果图描述（≤ 64 KB）
```

禁止在扩展目录下放置子目录、符号链接或额外文件。

---

## 3. `manifest.json` 接口规范

完整 JSON Schema 见 [`schema/manifest.schema.json`](../schema/manifest.schema.json)：

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | string | 是 | 唯一标识，须与目录名完全一致，正则 `^[a-z0-9][a-z0-9-]{2,47}$` |
| `name` | string | 是 | 展示名称（2–48 字符） |
| `version` | string | 是 | 语义化版本号 `MAJOR.MINOR.PATCH`；更新已有扩展时必须严格递增 |
| `category` | string | 是 | 扩展类别：`theme` / `dict` / `phrases` / `aux` / `translate` |
| `author` | string | 是 | 作者名或 GitHub 用户名 |
| `license` | string | 是 | SPDX 开源/内容许可：`MIT` / `Apache-2.0` / `BSD-3-Clause` / `CC0-1.0` / `CC-BY-4.0` / `CC-BY-SA-4.0` / `GPL-3.0` / `LGPL-3.0` |
| `description` | string | 是 | 功能简介（8–280 字符） |
| `min_ime_version` | string | 是 | 要求的最低 CorspiiIME 版本（如 `0.9.76`） |
| `entry` | string | 是 | 入口文件名，必须与 `category` 严格对应 |
| `homepage` | string | 否 | 项目主页链接（仅限 `https://`） |

---

## 4. 五类扩展载荷接口详解

### 4.1 主题扩展（`category: "theme"`, `entry: "theme.ini"`）

大小上限 **16 KB**、最多 **200 行**。纯 `key=value` 格式（`#` 开头为注释）：

```ini
# 示例：theme.ini
theme=glassv2                 # default | glass | glassv2
color_mode=dark               # light | dark | system
panel_color=#2E3440           # 浅色面板背景（6位十六进制 RGB）
panel_color_dark=#2E3440      # 深色面板背景
highlight_color=#88C0D0       # 选中高亮色
candidate_text_color=#ECEFF4  # 候选字色（auto 或 #RRGGBB）
selected_text_color=#2E3440   # 选中字色（auto 或 #RRGGBB）
reading_color=auto            # 拼音字色（auto 或 #RRGGBB）
corner_radius=14              # 圆角半径（0–28）
glass_clarity=80              # 凝光通透度（0–100）
glass_opacity=28              # 浮光染色不透明度（0–100）
glass_blur=1                  # 浮光背景模糊（0 关闭 / 1 轻微 / 2 较强）
glass_shadow=1                # 阴影开关（0/1）
glass_refraction=1            # 折射光感开关（0/1）
glass_border=0                # 胶囊边框开关（0/1）
font_size=15                  # 候选字号（11–40）
```

> 卸载或停用主题扩展时，CorspiiIME 会自动恢复用户安装主题前的原始外观备份。

### 4.2 词库扩展（`category: "dict"`, `entry: "dict.txt"`）

大小上限 **5 MB**、最多 **100,000 行**。每行一条词条，使用 TAB 分隔（`#` 开头为注释）：

```text
# 词语<TAB>拼音（空格分隔）[<TAB>词频权重]
心宿输入法	xin su shu ru fa	5000
赛博朋克	sai bo peng ke	3000
```

安装后由输入法自动复制到外部词库目录并触发后台增量合并；卸载后自动清理并重建词典。

### 4.3 短语扩展（`category: "phrases"`, `entry: "phrases.txt"`）

大小上限 **512 KB**、最多 **5,000 行**。支持 `触发码<TAB>短语内容`、`触发码<TAB>序号<TAB>短语内容` 或 `触发码=短语内容`：

```text
# 触发码<TAB>上屏文本
lgtm	LGTM，代码审查通过！
shrug	¯\_(ツ)_/¯
```

### 4.4 辅助码扩展（`category: "aux"`, `entry: "aux.txt"`）

大小上限 **2 MB**、最多 **80,000 行**。每行 `单字<TAB>辅助码1 辅助码2`：

```text
# 字<TAB>码1 码2
泥	in
明	je
```

### 4.5 边写边译扩展（`category: "translate"`, `entry: "translate.json"`）

大小上限 **16 KB**、最多 **100 行**。由输入法宿主安全执行异步防抖翻译，**不允许**扩展声明任意自定义 URL（杜绝 SSRF 与数据外泄）：

```json
{
  "schema": 1,
  "enabled_by_default": false,
  "hotkey": "Ctrl+Alt+T",
  "source_lang": "auto",
  "target_lang": "en",
  "provider": "auto",
  "debounce_ms": 280,
  "max_chars": 200
}
```

- `provider`: `"auto"`（优先复用用户已配置的外接 AI 模型，未配置时回退内置公共翻译）、`"public"` 或 `"ai"`。
- `target_lang`: 支持 `en` / `ja` / `ko` / `zh-CN` / `zh-TW` / `fr` / `de` / `es` / `ru`。

---

## 5. 本地测试与预检

1. **在 CorspiiIME 中本地试装**：
   打开 CorspiiIME 设置 → **扩展** → 点击 **「安装本地扩展」**，选择你的 `theme.ini` / `dict.txt` / `phrases.txt` / `translate.json` 即可在真实输入环境中实时验证效果。
2. **运行官方 10 项安全与合规校验脚本**：
   ```bash
   python tools/validate_extensions.py
   ```
   确认输出 `SECURITY & COMPLIANCE GATE PASSED` 后再提交 Pull Request。
