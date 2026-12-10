# ipqc-cli

[English](./README.en.md) · **简体中文**

> 零依赖的终端出口 **IP 纯净度检测** CLI、**Claude IP 检测**脚本与 **Claude Code 终端出口核对**（`SessionStart` Hook）工具。  
> 网页端可视化诊断与 9 维风控报告由 **[Claude IP 检测与 9 维环境风控排查（ipqc.cc/claude）](https://ipqc.cc/claude)** 与 **[IP 纯净度检测（ipqc.cc）](https://ipqc.cc/)** 提供支持。

---

## 为什么做这个工具？

在终端里使用 Claude Code、Codex CLI 或各类 AI 开发工具时，经常会遇到浏览器检测正常、终端实际请求却异常的落差：

1. **网页端与终端出口不一致（Split Routing）**：浏览器能正常打开 `ipqc.cc` 或 `claude.ai`，但终端直连或环境变量走的是另一条出口，触发 HTTP `403` 或连接重置。通过 `ipqc --link <token>` 即可与 [网页 vs 终端出口对比页（ipqc.cc/cli）](https://ipqc.cc/cli) 一键联动核对。
2. **肉眼只看“国家对不对”不够**：`claude.ai/cdn-cgi/trace` 返回了目标地区，并不代表该 IP 没有命中 Spamhaus DROP / DNSBL 黑名单，也不代表它不是纯骨干网（`backbone_transit`）、高频机房段或未确认家宽（`isp_unverified`）。
3. **不想在终端装一堆臃肿依赖**：`ipqc-cli` 采用原生 Node.js >= 18 ESM 编写，**零第三方 npm 依赖**，开箱即用；无 Node 环境也提供纯 `curl` POSIX Shell 检测脚本。

相关网页端公开诊断工具：
- [Claude IP 检测与 9 维环境风控排查](https://ipqc.cc/claude)
- [IP 纯净度检测与多库对比首页](https://ipqc.cc/)
- [网页 vs 终端出口联动对比](https://ipqc.cc/cli)
- [公开评分规则与数据源说明](https://ipqc.cc/methodology)

---

## 快速开始

需要 Node.js >= 18（无需安装任何第三方依赖）：

```bash
# 1. 检测当前终端默认出口 IP 纯净度 + Claude / ChatGPT / Gemini 连通性
npx -y github:bozhouDev/ipqc-cli

# 2. Claude Code 终端出口核对：比对 whoami 与 claude.ai trace 分流并脱敏显示 IP
npx -y github:bozhouDev/ipqc-cli claude --mask

# 3. 查询指定 IP（示例使用 RFC 5737 文档保留地址）
npx -y github:bozhouDev/ipqc-cli 198.51.100.42

# 4. 生成可直接贴到 NodeSeek / linux.do / GitHub Issue 的中文脱敏 Markdown 评测卡
npx -y github:bozhouDev/ipqc-cli claude --mask --md

# 5. 与 https://ipqc.cc/cli 联动，一键对比网页出口与当前终端出口是否一致
npx -y github:bozhouDev/ipqc-cli --link <token>
```

如果没有安装 Node.js，也可以直接运行纯 Shell + `curl` 检测脚本：

```bash
curl -fsSL https://raw.githubusercontent.com/bozhouDev/ipqc-cli/main/scripts/ipqc-curl.sh | sh -s -- --mask
```

---

## 网页 vs 终端出口联动对比（`--link <token>`）

排查「浏览器测出来没问题，但终端 Claude Code 报错」时，最快的方法是直接对比网页与终端各自访问 `ipqc.cc` 的出口 IP：

1. 在浏览器打开 **[ipqc.cc/cli](https://ipqc.cc/cli)**，页面会自动生成一个 2 分钟有效的联动令牌（例如命令里的 `t=abcd2345`）；
2. 在本机终端运行：

```bash
npx -y github:bozhouDev/ipqc-cli --link abcd2345
# 若已全局安装：ipqc --link abcd2345
# 需要脱敏展示或输出 Markdown 卡片：ipqc --link abcd2345 --mask --md
```

3. 终端会只读上报当前出口并实时回显网页出口 vs 终端出口的比对结论，同时浏览器页面会自动亮灯更新。搭配 `--strict` 时，若网页与终端出口不一致会返回退出码 `2`。

---

## 接入 Claude Code Hook（启动会话自动体检）

在 `~/.claude/settings.json`（或项目 `.claude/settings.json`）中加入 `SessionStart` Hook（见 [`examples/claude-settings.json`](./examples/claude-settings.json)）：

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

如果希望在遇到硬风险信号时**主动阻断启动**（返回退出码 `2`）：

```json
"command": "npx -y github:bozhouDev/ipqc-cli hook --mask --strict --min-score 60"
```

### Guard 分级与 `--strict` 阻断规则

开启 `--strict`（或别名 `--block-on-unsupported`）后，满足任一高置信度网络层风险会返回退出码 `2`：

- `https://api.anthropic.com/v1/models` 返回 HTTP `403`
- IP 命中 Tor 出口节点、Spamhaus DROP 或 Spamhaus ASN-DROP
- IP 命中高置信黑名单组合（有效 DNSBL >= 2 或 IPsum >= 3）
- 指定 `--min-score <n>` 且当前出口纯净度分值低于 `<n>`，或处于证据不足无法出分状态

以下网络层信号会输出谨慎告警 `WARN`（不再静默 `PASS`，默认退出码 `0`）：

- 数据中心 / 云厂商机房 ASN（`isDatacenter`）
- 纯骨干转接 / 批发传输网络（`backbone_transit`，非家庭宽带接入段）
- 运营商网络但缺乏家宽核验证据（`isp_unverified`）
- 证据不足暂不出分（`score.value === null`，展示为 `—（证据不足）`）
- 浏览器/默认出口与 `claude.ai` 出口分流不一致、或单条黑名单命中

---

## 输出示例

### 1. 中文 Markdown 评测卡（`ipqc claude --mask --md`）

适合直接粘贴到 NodeSeek / linux.do / GitHub Issue 讨论（自动脱敏 IP 与 PTR 敏感前缀，包含 PTR 反向解析与扣分明细）：

```markdown
### IPQC 终端出口与 Claude IP 诊断卡（`198.51.x.x`）

| 检测维度 | 结果 |
| :--- | :--- |
| **出口 IP** | `198.51.x.x` |
| **纯净度评分** | **85 / 100**（纯净） |
| **网络类型** | 数据中心/机房（Example Cloud） |
| **PTR 反向解析** | `***.example-cloud.net`（FCrDNS 正向回验通过） |
| **ASN / 机构** | AS64512 Example Cloud Inc. |
| **归属地** | 美国 · Los Angeles |
| **原生 / 广播** | 疑似原生（登记 US / 定位 US） |
| **同网段邻居** | 同 /24 网段内未发现命中公开高置信黑名单的异常邻居 |
| **风险信号** | 数据中心/机房（Example Cloud） |
| **claude.ai 边缘** | 可达（US / LAX） |
| **api.anthropic.com** | 可达（HTTP 401） |
| **守卫结论** | **谨慎提示（WARN）** |

#### 扣分与证据明细
- `-15` 数据中心 / 云机房段（Example Cloud） · 离线云厂商/机房库

> 由 [ipqc-cli](https://github.com/bozhouDev/ipqc-cli) 生成 · [Claude IP 检测与 9 维环境排查 · ipqc.cc/claude](https://ipqc.cc/claude) · 仅反映网络与公开 IP 信号（账号历史、支付资料与使用行为另算）
```

### 2. 终端文本摘要（`ipqc claude --mask`）

```text
ipqc-cli v0.1.0 — claude

  Target IP   : 198.51.x.x
  Purity Score: 85/100（纯净）
  IP Type     : 数据中心/机房（Example Cloud）
  PTR (rDNS)  : ***.example-cloud.net（FCrDNS 正向回验通过）
  ASN         : AS64512 Example Cloud Inc.
  Geo         : US · 美国 · Los Angeles
  Native Check: 疑似原生（登记 US / 定位 US）
  Neighbors   : 同 /24 网段内未发现命中公开高置信黑名单的异常邻居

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
| `ipqc` / `ipqc check` | 检查当前终端出口 IP 纯净度评分及主流 AI 接口连通性 |
| `ipqc claude` | 聚焦 Claude / Anthropic 出口质量、分流比对与风控信号 |
| `ipqc hook` | 为 Claude Code `SessionStart` 优化的单行紧凑摘要（支持缓存） |
| `ipqc <ip>` | 查询指定 IPv4 或 IPv6 地址的纯净度报告 |
| `--link <token>` | 联动 [ipqc.cc/cli](https://ipqc.cc/cli) 上报当前终端出口，对比网页与终端 IP 是否一致 |
| `--md` | 输出 Markdown 评测卡（默认中文，支持 `--lang en` 切换英文） |
| `--json` | 输出结构化 JSON（配合 `--mask` 时同步脱敏 IP、CIDR 与 PTR） |
| `--mask` | 脱敏输出中的 IP 地址与 PTR 主机名前缀（例如 `198.51.x.x`、`2001:db8::xxxx`） |
| `--lang <zh\|en>` | 设置 Markdown、联动提示与证据不足标签语言（默认 `zh`） |
| `--strict` | 遇到 HTTP 403 / Tor / DROP / 低于最低分或 `--link` 不一致时以退出码 `2` 阻断 |
| `--min-score <0-100>` | 配合 `--strict` 设定最低可接受纯净度分数 |
| `--no-cache` | 跳过本地 15 分钟缓存 |
| `--refresh` | 携带 `?refresh=1` 触发 `ipqc.cc` 上游刷新（受上游限频保护） |
| `--offline` | 仅读取 `ipqc.cc` 离线库缓存，降低查询延迟 |

---

## 隐私、缓存与边界声明

- **本地缓存降噪**：结果默认按「模式 + 出口 IP + `claude.ai` 出口 IP」隔离缓存在 `~/.cache/ipqc-cli/cache.json`（TTL **15 分钟**），避免频繁触发 Claude Code 会话时重复请求外部 API，同时在出口 IP 切换后立即失效重测。
- **只读最小探测**：不会登录账号、不发送真实业务 Prompt、不读取本地任何凭证或 Key，仅对公开端点执行只读 HTTP 状态 / Trace 检查；`--link` 令牌 2 分钟自动失效，服务端不长期保存用户记录。
- **客观评估边界**：本工具仅反映**网络传输层与公开 IP 历史信誉信号**（ASN 归属、黑名单、PTR、广播地与可达性 HTTP 状态码），不代表、也无法推断任何账号自身历史、注册资料、支付方式或使用行为合规状态。
- **数据源致谢**：IP 地理定位、ASN 及公开威胁情报由 [ipqc.cc](https://ipqc.cc/)（[公开规则说明](https://ipqc.cc/methodology)）聚合提供，其中部分离线库包含 DB-IP Lite 数据（依据 CC BY 4.0 许可署名）。

---

## 本地开发与测试

```bash
git clone https://github.com/bozhouDev/ipqc-cli.git
cd ipqc-cli
npm test
```

使用原生 `node --test`，在 Node.js 18 / 20 / 22 均可直接运行，无构建步骤。MIT License。
