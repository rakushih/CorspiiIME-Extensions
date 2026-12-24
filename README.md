# CorspiiIME Extensions

心宿输入法（CorspiiIME）官方扩展市场仓库。

## 工作方式
- 所有扩展存放在 `extensions/<extension-id>/` 目录中，包含 `manifest.json` 与扩展资源文件。
- 推送新扩展或更新版本后，GitHub Actions 会自动校验清单、计算 SHA-256 并更新根目录的 `registry.json`，同时刷新 jsDelivr CDN 缓存。
- CorspiiIME 设置 →「扩展」页面会自动拉取最新 `registry.json`，展示新插件与已安装插件的更新提示，支持一键安装、更新、启停与卸载。

## 支持的扩展分类 (`category`)
- `theme`：主题配色文件（`.ini`）
- `dict`：扩展词库文件（`.txt`，`词\t拼音\t词频`）
- `phrases`：快捷短语 / 颜文字包（`.txt`，`编码\t内容`）
- `aux`：辅助码表文件（`.txt`）
