# 安全、合规与闭源隔离规范（Security & Compliance Policy）

为保护每一位 CorspiiIME 用户的设备安全与隐私，并确保核心闭源引擎资产不被泄露，所有提交至本扩展市场仓库的内容必须同时通过 **自动化 10 项安全门禁** 与 **维护者人工复核**。

---

## 1. 严禁行为（零容忍红线）

1. **禁止可执行代码与脚本**：严禁包含 `.exe`、`.dll`、`.bat`、`.cmd`、`.ps1`、`.vbs`、`.js`、`.py`、`.sh`、`.msi`、`.lnk`、`.zip` 等任何可执行、脚本或二进制文件；严禁夹带 NUL 字节或 PE/ELF/ZIP 文件头。
2. **禁止危险命令与钓鱼链接**：词库、短语或说明中严禁包含恶意命令注入（如 `powershell -enc`、`cmd /c`、`mshta`、`certutil`）、危险 URI（`javascript:`、`file:///`）以及钓鱼、木马、赌博、诈骗或垃圾推广广告链接。
3. **禁止隐私与密钥泄露**：严禁包含任何真实个人隐私信息（手机号、身份证号、住址等）、API Key（`sk-...`）、GitHub Token（`ghp_` / `github_pat_`）、云厂商密钥或私钥。
4. **禁止违法违规与侵权内容**：严禁包含违法暴力、色情低俗、仇恨歧视、侵权盗版内容；所有扩展必须在 `manifest.json` 中明确声明合规的 `license`（SPDX），确保作者有权分发相关词库或配置。
5. **禁止隐藏字符与双向文本攻击**：严禁包含控制字符及 Unicode BiDi 覆盖字符（Trojan Source `U+202A–U+202E` / `U+2066–U+2069`）。
6. **禁止越权修改与伪造校验和**：社区 PR 仅允许修改 `extensions/<your-id>/` 目录；禁止手动修改 `registry.json`、`tools/`、`.github/` 或他人维护的扩展目录。

---

## 2. 闭源区域防泄密红线

CorspiiIME 主程序与 Hex-wordcore 核心引擎包含闭源商业/专有组件。为确保闭源资产绝对安全：

- 扩展市场仓库 **完全公开且独立**，仅托管声明式数据、公开 Schema、开发文档与校验脚本；
- 严禁在 PR、Issue、词库或文档中上传、反编译、泄露任何闭源二进制（如 `hexcore.dll`、`hexcore_client.dll`）、内部 C/Rust FFI 私有符号、闭源词典/语言模型数据文件或签名私钥；
- `validate_extensions.py` 会自动扫描并拦截任何对内部专有符号或受保护核心文件名的引用。

---

## 3. 审核、更新与紧急下架机制

- **自动门禁**：每个 PR 自动运行 `.github/workflows/pr-security-gate.yml`（10 项安全与合规校验 + PR 范围限制 + 版本号单调递增校验）。
- **人工复核**：由 `.github/CODEOWNERS` 指定维护者审核内容质量、合规性与命名冲突后方可合并。
- **可信发布**：合并到 `main` 后，由受信任的 `build-registry.yml` 自动重新计算 SHA-256 生成 `registry.json` 并刷新 jsDelivr CDN，无需人工干预。
- **违规举报与下架**：发现任何安全风险、侵权或违规扩展，请通过 [安全与违规举报 Issue 模板](../.github/ISSUE_TEMPLATE/report-extension.md) 提交，维护者核实后将立即从 `registry.json` 下架并刷新 CDN。
