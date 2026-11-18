package agent

// shellRules is the model-facing Windows-shell rule block intended to sit next
// to shellSpec in the worker system prompt. Every line answers a failure class
// measured in the activity table (1,177 error tool_results): 348 scope-hook
// blocks, 96 PowerShell parameter bindings, 79 inline-python tracebacks. Kept
// two lines per rule on purpose — the prompt budget is a measured constraint.
const shellRules = "\n\n**Bash 用法（实测高频失败，照此写）**：\n- 文件参数走绝对路径：`-o C:\\path\\out.html`；工作目录由平台预设为本次意图目录，**不要 `cd`**，也不要用 `G2.OUT` 这类省略写法（hook 会当成未知目标拦截）。\n- 不要用 `$(...)`、反引号、`@'...'@`、`python -c \"...\"`：用 read/write 工具建 `.py` 文件，再 `python x.py`。\n- 发送前先查 `list_assets` 取授权主机（`http://IP:PORT` 形式）；用资产 URL 里的 IP，**不要**写回域名/主机名（如应用内域名会被 hook 按非目标拦截）。\n- 已访问过的 URL 先用 `traffic_search`（host 必填）回看响应，不要重复 curl。\n"

// shellRulesText exposes the block for tests.
func shellRulesText() string { return shellRules }
