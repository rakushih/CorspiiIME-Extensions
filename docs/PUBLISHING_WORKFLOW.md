# 扩展发布流程（Publishing Workflow）

社区开发者向 CorspiiIME 扩展市场发布新扩展或更新已有扩展，只需 5 步：

```text
1. Fork 仓库 → 2. 创建 extensions/<id>/ → 3. 本地测试 & 安全预检 → 4. 提交 PR（自动安全门禁 + 人工审核）→ 5. 合并即自动上线
```

## 步骤 1：Fork 并克隆仓库

1. 访问 [rakushih/CorspiiIME-Extensions](https://github.com/rakushih/CorspiiIME-Extensions) 并点击右上角 **Fork**。
2. 克隆你自己的 Fork 到本地并新建分支：
   ```bash
   git clone https://github.com/<你的用户名>/CorspiiIME-Extensions.git
   cd CorspiiIME-Extensions
   git checkout -b feat/my-extension
   ```

## 步骤 2：编写扩展文件

在 `extensions/<你的扩展id>/` 下创建 `manifest.json` 和对应的入口载荷文件（例如 `theme.ini` / `dict.txt` / `phrases.txt` / `aux.txt` / `translate.json`）。

> 也可以直接使用我们的 **[网页发布向导](https://rakushih.github.io/CorspiiIME-Extensions/publish.html)** 在线生成合规的 `manifest.json` 并完成前端预检！

## 步骤 3：本地验证与安全预检

1. 在 CorspiiIME 设置 → **扩展** → **安装本地扩展** 中实际加载测试。
2. 在仓库根目录运行官方安全门禁脚本：
   ```bash
   python tools/validate_extensions.py
   ```
3. **不要**手动修改 `registry.json`（该文件在 PR 合并后由 CI 自动重新生成并计算 SHA-256）。

## 步骤 4：提交 Pull Request

1. 推送分支并向 `rakushih/CorspiiIME-Extensions` 的 `main` 分支发起 Pull Request。
2. 完整勾选 PR 模板中的所有安全与合规确认项。
3. GitHub Actions 将自动运行 **PR Security & Compliance Gate**（10 项全检 + PR 范围限制 + 版本递增校验）。
4. 门禁全部变绿后，等待仓库维护者完成人工复核并合并。

## 步骤 5：自动发布与全球同步

PR 合并到 `main` 后：
- `build-registry.yml` 自动重新校验全量扩展、计算最新 `SHA-256` 写入 `registry.json` 并自动清除 jsDelivr CDN 缓存；
- 全球所有 CorspiiIME 用户的「扩展」页面会在下次同步时**自动发现新扩展或提示新版本「更新」**！
