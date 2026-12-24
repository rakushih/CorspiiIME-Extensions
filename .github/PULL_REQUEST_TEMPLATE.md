## 扩展提交信息

- **扩展 ID**：`extensions/<your-id>`
- **扩展名称**：
- **扩展类型**：`theme` / `dict` / `phrases` / `aux` / `translate`
- **版本号**：`1.0.0`
- **开源/内容协议（SPDX）**：`MIT` / `CC0-1.0` / ...

## 变更说明

（简要介绍此扩展的功能或本次版本更新内容）

## 安全与合规自查清单（必选）

- [ ] 仅修改了 `extensions/<your-id>/` 目录内的文件，**未修改** `registry.json`、`tools/` 或 `.github/`
- [ ] 所有文件均为纯 UTF-8 声明式文本，不含任何可执行文件、脚本、二进制或外部链接钓鱼/木马内容
- [ ] 不含任何个人隐私数据、API Key、Token 或其他敏感凭证
- [ ] 不含任何违法违规、色情暴力、侵权盗版或垃圾推广内容，且拥有合法分发权
- [ ] 未包含或泄露任何 CorspiiIME 闭源核心组件、内部符号或专有数据文件
- [ ] 已在本地通过 `python tools/validate_extensions.py` 且在 CorspiiIME「安装本地扩展」中实测正常
