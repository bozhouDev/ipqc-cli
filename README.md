# ipqc-cli

[English](./README.en.md) · **简体中文**

> 零依赖的终端出口 IP 纯净度检测 CLI 与 Claude Code `SessionStart` Hook 工具。  
> 网页端可视化诊断与 9 维风控报告由 **[Claude IP 检测与 9 维环境风控排查（ipqc.cc/claude）](https://ipqc.cc/claude)** 与 **[IP 纯净度检测（ipqc.cc）](https://ipqc.cc/)** 提供支持。

---

## 为什么做这个工具？

在终端里使用 Claude Code、Codex CLI 或各类 AI 开发工具时，经常会遇到一个常见落差：

1. **网页端与终端出口不一致（Split Routing）**：浏览器能正常打开 `ipqc.cc` 或 `claude.ai`，但终端直连或环境变量走的是另一条出口，出现 HTTP `403`、频繁验证或连接重置。
2. **肉眼只看“国家对不对”不够**：`claude.ai/cdn-cgi/trace` 返回了目标地区，并不代表该 IP 段没有进入 Spamhaus DROP / DNSBL 黑名单，也不代表邻居段没有集中 abuse 记录。
3. **不想在终端装一堆臃肿依赖**：`ipqc-cli` 采用原生 Node.js >= 18 ESM 编写，**零第三方 npm 依赖**，开箱即用，同时也提供纯 `curl` POSIX Shell fallback。

想做网页版与终端出口对照排查，可参考：
- [Claude IP 检测与 9 维环境风控排查](https://ipqc.cc/claude)
- [网页 vs 终端出口联动对比](https://ipqc.cc/cli)
- [公开评分算法 v1.3 与数据源说明](https://ipqc.cc/methodology)

---

## 快速开始

需要 Node.js >= 18（无需任何 npm 安装依赖）：

```bash
# 1. 检测当前终端默认出口 + Claude / ChatGPT / Gemini 连通性
npx -y github:bozhouDev/ipqc-cli

# 2. 专注 Claude 出口、分流比对（whoami vs claude.ai trace）与风控信号，脱敏显示 IP
npx -y github:bozhouDev/ipqc-cli claude --mask

# 3. 查询指定 IP（示例使用 RFC 5737 测试网段）
npx -y github:bozhouDev/ipqc-cli 198.51.100.42

# 4. 生成可直接贴到 Issue / 技术论坛的 Markdown 脱敏诊断卡
npx -y github:bozhouDev/ipqc-cli claude --mask --md
```

如果没有安装 Node.js，也可以直接运行纯 Shell + `curl` 脚本：

```bash
curl -fsSL https://raw.githubusercontent.com/bozhouDev/ipqc-cli/main/scripts/ipqc-curl.sh | sh -s -- --mask
```

---

## 接入 Claude Code Hook（启动会话自动体检）

在你的 `~/.claude/settings.json`（或项目 `.claude/settings.json`）中加入 `SessionStart` Hook（见 [`examples/claude-settings.json`](./examples/claude-settings.json)）：

```json
{
  "hooks": {
    "SessionStart": [
      {
        "hooks": [
          {
            "type": "command",
            "command": "npx -y github:bozhouDev/ipqc-cli hook --mask"
          }
        ]
      }
    ]
  }
}
```

如果希望在遇到硬风控信号时**主动阻断启动**（返回退出码 `2`）：

```json
"command": "npx -y github:bozhouDev/ipqc-cli hook --mask --strict --min-score 60"
```

### `--strict` 阻断触发条件

开启 `--strict`（或别名 `--block-on-unsupported`）后，满足任一高置信度网络层风险会返回退出码 `2`：

- `https://api.anthropic.com/v1/models` 返回 HTTP `403`
- IP 命中 Tor 出口节点、Spamhaus DROP 或 Spamhaus ASN-DROP
- IP 命中高置信黑名单组合（有效 DNSBL >= 2 或 IPsum >= 3）
- 指定 `--min-score <n>` 且当前出口纯净度分值低于 `<n>`

其他如数据中心 ASN、单条普通黑名单或分流提醒仅输出 `WARN`，不阻断（退出码 `0`）。

---

## 输出示例

`ipqc claude --mask` 示例（使用 RFC 5737 保留示例 IP，已脱敏）：

```text
ipqc-cli v0.1.0 — claude

  Target IP   : 198.51.x.x
  Purity Score: 85/100 (纯净)
  IP Type     : 数据中心/机房
  ASN         : AS64512 Example Cloud Inc.
  Geo         : US · 美国 · Los Angeles
  Native Check: 原生/注册地一致
  Neighbors   : 同 /24 段未见高危集中标签

  Risk Flags  : Datacenter

  AI Edge & API Probes
    claude.ai trace   : OK (198.51.x.x, US / LAX)
    api.anthropic.com : reachable (HTTP 401)
    chatgpt.com trace : OK (198.51.x.x, US / LAX)
    api.openai.com    : reachable (HTTP 200)
    gemini API        : reachable (HTTP 400)

  Guard       : WARN
    - [WARN]  Datacenter / cloud ASN detected

  More details: https://ipqc.cc/claude
  Note: Network/IP signals only; account history and billing are separate.
```

---

## 全部命令与参数

| 参数 / 子命令 | 说明 |
| --- | --- |
| `ipqc` / `ipqc check` | 检查当前终端出口 IP 评分及主流 AI 接口连通性 |
| `ipqc claude` | 聚焦 Claude / Anthropic 出口质量、分流比对与 9 维信号 |
| `ipqc hook` | 为 `SessionStart` 优化的单行紧凑摘要（支持缓存） |
| `ipqc <ip>` | 查询指定 IPv4 或 IPv6 地址的纯净度报告 |
| `--md` | 输出 Markdown 表格卡片（适合提交 Issue、社群交流） |
| `--json` | 输出结构化 JSON（配合 `--mask` 时连 JSON 内 IP 也会脱敏） |
| `--mask` | 将输出中的 IP 地址脱敏（例如 `198.51.x.x`、`2001:db8::xxxx`） |
| `--strict` | 遇到 HTTP 403 / Tor / DROP / 低于最低分等硬风险时以退出码 `2` 阻断 |
| `--min-score <0-100>` | 配合 `--strict` 设定最低可接受纯净度分数 |
| `--no-cache` | 跳过本地 15 分钟缓存 |
| `--refresh` | 携带 `?refresh=1` 触发 `ipqc.cc` 上游刷新（受上游限频保护） |
| `--offline` | 仅读取 `ipqc.cc` 离线库缓存，降低查询延迟 |

---

## 隐私、缓存与边界声明

- **本地缓存降噪**：结果默认按「模式 + 出口 IP + `claude.ai` 出口 IP」隔离缓存在 `~/.cache/ipqc-cli/cache.json`（TTL **15 分钟**），避免频繁触发 Claude Code 会话时重复请求外部 API，同时在出口 IP 切换后立即失效重测。
- **只读最小探测**：不会登录账号、不发送真实业务 Prompt、不读取本地任何凭证或 Key，仅对公开端点执行只读 HTTP 状态 / Trace 检查。
- **客观评估边界**：本工具仅反映**网络传输层与 IP 历史信誉信号**（ASN 归属、黑名单、广播地与可达性 HTTP 状态码），不代表、也无法推断任何账号自身历史、注册资料、支付方式或合规状态。
- **数据源致谢**：IP 地理定位、ASN 及公开威胁情报由 [ipqc.cc](https://ipqc.cc/methodology) 聚合提供，其中部分离线库包含 DB-IP Lite 数据（依据 CC BY 4.0 许可署名）。

---

## 本地开发与测试

```bash
git clone https://github.com/bozhouDev/ipqc-cli.git
cd ipqc-cli
npm test
```

使用原生 `node --test`，在 Node.js 18 / 20 / 22 均可直接运行，无构建步骤。MIT License。
