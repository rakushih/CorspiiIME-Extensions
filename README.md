# CorspiiIME Extensions Marketplace

**CorspiiIME（心宿输入法）官方扩展市场仓库** — 为输入法「扩展」页面提供自动同步、一键安装、版本更新检测与 SHA-256 完整性校验，并向社区开发者开放安全、受控的扩展发布流程。

- 🌐 **扩展市场 & 发布门户**：[https://rakushih.github.io/CorspiiIME-Extensions/](https://rakushih.github.io/CorspiiIME-Extensions/)
- 🚀 **开发者发布向导**：[https://rakushih.github.io/CorspiiIME-Extensions/publish.html](https://rakushih.github.io/CorspiiIME-Extensions/publish.html)
- 📘 **扩展开发文档**：[`docs/DEVELOPER_GUIDE.md`](docs/DEVELOPER_GUIDE.md)
- 🛡️ **安全、合规与闭源隔离规范**：[`docs/SECURITY_AND_COMPLIANCE.md`](docs/SECURITY_AND_COMPLIANCE.md)
- 🔁 **完整发布流程**：[`docs/PUBLISHING_WORKFLOW.md`](docs/PUBLISHING_WORKFLOW.md)

## 官方与内置示例扩展

| ID | 名称 | 类型 | 说明 |
| --- | --- | --- | --- |
| `translate-live` | 边写边译（官方） | `translate` | `Ctrl+Alt+T` 一键开关实时翻译，中文组字同步显示多语种译文候选 |
| `theme-nord-glass` | 极光蓝调（Nord Glass） | `theme` | 柔和深灰蓝液态玻璃主题 |
| `dict-acg-gaming` | ACG 与游戏热词 | `dict` | 常用游戏与二次元扩展词库 |
| `phrases-dev-snippets` | 开发者常用短语 | `phrases` | Git / Markdown / 常用工程短语 |
| `phrases-kaomoji-pack` | 颜文字精选包 | `phrases` | 常用颜文字快捷短语 |

## 快速本地校验

```bash
python tools/validate_extensions.py
```
