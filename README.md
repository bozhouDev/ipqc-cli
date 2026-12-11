# ipqc-cli — Claude IP 检测 & Claude Code 终端出口风控 CLI

[English](./README.en.md) · **简体中文**

> `v0.2.0` · 零依赖的 **Claude IP 检测**、**Claude Code 终端 12 项体检（`doctor`）**、出口 **IP 纯净度查询**与 **`SessionStart` Hook** CLI 工具（Claude IP Check & Terminal Doctor CLI）。  
> 网页端 9 维环境排查与 Web + 终端 21 项联动体检由 **[Claude IP 检测与 9 维环境排查（ipqc.cc/claude）](https://ipqc.cc/claude)** 与 **[IP 纯净度检测（ipqc.cc）](https://ipqc.cc/)** 提供支持；配套开源 Agent Skill 见 **[ipqc-toolkit](https://github.com/bozhouDev/ipqc-toolkit)**。

---

## 在线网页检测 vs 终端命令行检测（为什么两个都要查？）

在排查 Claude / Claude Code 或其他 AI CLI 工具的网络环境时，浏览器与命令行进程往往处于不同的网络路径，只查一端容易遗漏真实风险：

| 对比维度 | 网页端 [`ipqc.cc/claude`](https://ipqc.cc/claude)（[EN](https://ipqc.cc/en/claude)） | 终端 `ipqc-cli` / `curl -s https://ipqc.cc`（EN：`curl -s https://ipqc.cc/en`） |
| :--- | :--- | :--- |
| **检测对象** | 浏览器当前页面会话与网页侧出口 | 终端 / Claude Code / Node / `curl` 实际进程出口 |
| **环境与泄露排查** | **9 维浏览器环境检测**、**WebRTC 泄露**、**DNS 泄露**、**IPv6 泄露** | **12 项终端环境体检**：Anthropic 四域名并发、TUN vs 环境变量、IPv6 双栈、`NO_PROXY`、时钟偏差 |
| **Anthropic 域名检查** | 检测 **4 个 Anthropic 相关域名**在浏览器侧的可达性与状态 | 并发探测 **4 个 Anthropic 域名** `cdn-cgi/trace` 与 `api.anthropic.com/v1/models` 延迟/响应码 |
| **分流冲突排查** | 展示浏览器出口 IP 与 [ipqc.cc/cli](https://ipqc.cc/cli) / 21 项联合视图 | 比对直连（无代理）、`ipqc.cc` 与 `api.anthropic.com` 出口，通过 `--link <token>` 同步点亮网页全部终端项 |
| **ASN 与黑名单** | IP 纯净度评分、Dual-ISP vs 伪双 ISP、Radar 人类占比、**9 家实时 DNSBL** + 离线库 | 复用同源 RDAP Dual-ISP 分类、Radar 流量画像、PTR、`/24` 邻居与 **9 家 DNSBL 黑名单** |
| **自动化集成** | 一键打开可视化报告与多库对照 | 原生 **Claude Code `SessionStart` Hook**，支持 `--strict` 返回退出码 `2` 阻断 |

**结论**：先用网页端 [`ipqc.cc/claude`](https://ipqc.cc/claude) 完成 **WebRTC / DNS / IPv6 泄露**与 **9 维浏览器环境排查**，再在终端运行 `npx -y github:bozhouDev/ipqc-cli doctor --mask`（或用 `--link <token>` 联动同步），即可拼齐 **Web 9 项 + 终端 12 项 = 21 项全链路体检**。

---

## 为什么做这个工具？

在终端里使用 Claude Code、Codex CLI 或各类 AI 开发工具时，经常会遇到浏览器检测正常、终端实际请求却异常的落差：

1. **网页端与终端出口不一致（Split Routing / 仅环境变量代理 vs TUN）**：浏览器能正常打开 `claude.ai`，但终端直连或代理环境变量未生效、或 4 个 Anthropic 域名各自走了不同出口，导致 HTTP `403` 或连接重置。通过 `ipqc doctor --mask` 与 `ipqc --link <token>` 即可定位。
2. **肉眼只看“国家对不对”不够**：`cdn-cgi/trace` 返回目标地区，并不代表该 IP 没有命中 Spamhaus DROP / 9 家 DNSBL 黑名单，也不代表它不是机房托管伪双 ISP（`subleased_hosting`）、纯骨干转接（`backbone_transit`）或未核验运营商网段（`isp_unverified`）。
3. **环境变量配置隐患**：`ANTHROPIC_BASE_URL` 被设为非官方中转端点、`ANTHROPIC_API_KEY` 覆盖订阅登录、或配置代理后 `NO_PROXY` 漏掉 `localhost` / `127.0.0.1` 导致本地 OAuth 回调受阻。`ipqc-cli` 仅读取变量名与安全布尔值，绝不读取或打印任何密钥、Token 或密码。
4. **零依赖开箱即用**：采用原生 Node.js >= 18 ESM 编写（内置零依赖 HTTP/HTTPS/SOCKS5 代理感知请求），**零第三方 npm 依赖**；无 Node 环境也支持一行 `curl -s https://ipqc.cc` 或纯 `curl` POSIX Shell 脚本。

相关网页端与配套工具：
- [Claude IP 检测与 9 维环境风控排查（中文）](https://ipqc.cc/claude) · [English Audit (`ipqc.cc/en/claude`)](https://ipqc.cc/en/claude)
- [IP 纯净度检测与泄露排查首页（中文）](https://ipqc.cc/) · [English (`ipqc.cc/en`)](https://ipqc.cc/en)
- [网页 vs 终端出口联动对比](https://ipqc.cc/cli)
- [公开评分规则与数据源说明](https://ipqc.cc/methodology)
- [ipqc-toolkit（开源 Agent Skill：真住宅四关核验 + 纯净度 + 9 家 DNSBL）](https://github.com/bozhouDev/ipqc-toolkit)

---

## 快速开始

需要 Node.js >= 18（无需安装任何第三方依赖）。当前可直接通过 GitHub 运行，待 npm 包发布后也可直接使用 `npx ipqc-cli`：

```bash
# 1. Claude Code 终端 12 项体检清单（脱敏展示 IP 与 PTR，立即可用）
npx -y github:bozhouDev/ipqc-cli claude --mask
npx -y github:bozhouDev/ipqc-cli doctor --mask

# （npm 发布后等价命令）
npx ipqc-cli doctor --mask

# 2. 检测当前终端默认出口 IP 纯净度 + Claude / ChatGPT / Gemini 连通性
npx -y github:bozhouDev/ipqc-cli

# 3. 查询指定 IP（示例使用 RFC 5737 文档保留地址）
npx -y github:bozhouDev/ipqc-cli 198.51.100.42

# 4. 生成可直接贴到 NodeSeek / linux.do / GitHub Issue 的中文脱敏 Markdown 评测卡（含 12 项体检表）
npx -y github:bozhouDev/ipqc-cli doctor --mask --md

# 5. 与 ipqc.cc/claude 和 ipqc.cc/cli 深度联动，同步全部终端体检项
npx -y github:bozhouDev/ipqc-cli --link <token>
```

如果不方便运行 Node.js，也可以直接用 `curl` 查看当前终端出口纯净度报告，或运行纯 Shell 探测脚本：

```bash
# 一行 curl 查看终端当前出口纯文本报告（中文 / 英文）
curl -s https://ipqc.cc
curl -s https://ipqc.cc/en

# 纯 Shell + curl 深度探测（含 api.anthropic.com & claude.ai trace、直连对比、变量名审计、401/403 状态码）
curl -fsSL https://raw.githubusercontent.com/bozhouDev/ipqc-cli/main/scripts/ipqc-curl.sh | sh -s -- --mask
```

---

## Claude Code 终端 12 项体检清单（`ipqc claude` / `ipqc doctor`）

`v0.2.0` 起，`ipqc claude` 与 `ipqc doctor` 会并发运行 **4 组共 12 项**针对 Claude Code 终端的只读深度检测（默认不发送任何本地密钥或凭证）：

| 分组 | 体检项 | 检测内容与判断重点 |
| :--- | :--- | :--- |
| **A. 出口与深层证据** | 1. **Anthropic API 真实出口** | 实测 `api.anthropic.com/cdn-cgi/trace` 真实出站 IP，校验是否属于受支持地区及纯净度评分 |
| | 2. **RDAP 双 ISP 核验** | 区分真双 ISP 原生家宽（`native_isp`）、托管转租伪双 ISP（`subleased_hosting`）、纯骨干转接（`backbone_transit`）、机房（`datacenter`）与未核验运营商（`isp_unverified`） |
| | 3. **Radar 流量画像与 `/24` 邻居** | 展示所属 ASN 的 Cloudflare Radar 人类流量占比（`humanRatio`，缺失时如实标注暂缺）及同 `/24` 网段命中高置信黑名单邻居数 |
| **B. 终端分流与双栈路由** | 4. **四域名出口一致性** | 并发核对 `api.anthropic.com`、`claude.ai`、`console.anthropic.com`、`platform.claude.com` 四个域名出口 IP 是否一致 |
| | 5. **TUN 接管 vs 环境变量代理** | 对比不经代理的直连（**仅安全探测 `ipqc.cc/api/whoami?f=ip`，绝不直连 Anthropic/Claude 域名**）与实际 `api.anthropic.com` 出口，识别系统级 TUN 接管还是仅靠代理环境变量生效 |
| | 6. **终端 IPv6 双栈出站** | 探测 `v6.ipqc.cc`，发现终端存在意外 IPv6 出口或跨区/受限地区 IPv6 流量时及时告警 |
| **C. 本地环境变量与时钟** | 7. **代理环境变量与 `ANTHROPIC_BASE_URL`** | 仅扫描 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` / `ANTHROPIC_BASE_URL` **变量名与官方/自定义布尔状态**（绝不读取打印值）；发现自定义中转 URL 或 `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` 覆盖订阅时会发出提示 |
| | 8. **`NO_PROXY` 本地 OAuth 安全** | 若设置了代理环境变量但 `NO_PROXY` 未包含 `localhost`、`127.0.0.1`、`::1` 或 `*`，提示可能影响 Claude Code 本地 OAuth 登录回调 |
| | 9. **系统时区与时钟偏差** | 输出系统 IANA 时区，并对比服务端时间校验本机时钟偏差（偏差超过 120 秒时告警） |
| **D. 接口连通、状态与网页联动** | 10. **`api.anthropic.com` 接口探活** | 只读请求 `/v1/models` 测量响应状态（`401` 表示网络直通且接口可达，`403` 提示拦截/地区异常）与延迟 |
| | 11. **Claude 官方服务状态** | 读取 `ipqc.cc/api/claude-status` 官方状态汇总，区分本机网络问题与官方服务降级 |
| | 12. **网页 21 项联动引导** | 提示通过 `ipqc.cc/claude`（浏览器 9 项）+ `ipqc --link <token>`（终端 12 项）合成完整 21 项排查 |

---

## 网页 vs 终端深度联动（`--link <token>`）

排查「浏览器测出来没问题，但终端 Claude Code 报错」或希望一次性点亮 **[ipqc.cc/claude](https://ipqc.cc/claude)** 上全部终端体检项时：

1. 在浏览器打开 **[ipqc.cc/claude](https://ipqc.cc/claude)** 或 **[ipqc.cc/cli](https://ipqc.cc/cli)**，获取 2 分钟有效的联动令牌（例如 `t=abcd2345`）；
2. 在本机终端运行：

```bash
npx -y github:bozhouDev/ipqc-cli --link abcd2345
# 也支持从 doctor / claude 子命令联动，或配合脱敏 / Markdown 输出：
npx -y github:bozhouDev/ipqc-cli doctor --link abcd2345 --mask --md
```

3. `v0.2.0` 默认通过 `POST /api/cli-session/<token>` 自动同步终端深层只读摘要（`api.anthropic.com` 出口 trace、直连不经代理的 `ipqc.cc` 出口、终端 IPv6 状态、代理变量名列表、`NO_PROXY` 本地回环布尔值、`ANTHROPIC_BASE_URL` 官方校验），**绝不上传或打印任何密钥、Token、代理密码或自定义 URL**，网页侧会自动亮灯展示全部终端排查项；若远端接口尚未升级，客户端会自动平滑回退到旧版 `GET /api/cli-text?t=<token>` + `GET /api/cli-session?t=<token>` 联动。搭配 `--strict` 时，网页与终端出口不一致会返回退出码 `2`。

---

## 配套 Agent Skill：`ipqc-toolkit`

如果你希望在 Claude Code、Codex、Cursor、Gemini 或 Antigravity 中直接用自然语言让 AI 帮你完成**真住宅 IP 四关核验（服务端第 1/4 关 + 本机直连五家 RIR RDAP 第 2/3 关）**、**IP 纯净度评分明细**与**9 家实时 DNSBL 分类查询**，可以配合使用配套开源 Skill 仓库：

- **[bozhouDev/ipqc-toolkit](https://github.com/bozhouDev/ipqc-toolkit)**（零外部依赖 Agent Skill）
- 安装：`npx skills@latest add bozhouDev/ipqc-toolkit -g`
- 网页端参考：[ipqc.cc](https://ipqc.cc/) · [ipqc.cc/claude](https://ipqc.cc/claude) · [ipqc.cc/en/claude](https://ipqc.cc/en/claude)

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
- 本地检测到自定义 `ANTHROPIC_BASE_URL`、代理环境变量缺失 `NO_PROXY` 本地回环，或时钟偏差超过 120 秒

---

## 输出示例

### 1. 中文 Markdown 评测卡（`ipqc doctor --mask --md`）

适合直接粘贴到 NodeSeek / linux.do / GitHub Issue 讨论（自动脱敏 IP、CIDR 与 PTR 敏感前缀，包含 PTR 反向解析、扣分明细与 12 项终端体检表）：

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

#### Claude Code 终端 12 项环境体检
| 状态 | 检测项 | 终端结果 |
| :--- | :--- | :--- |
| `PASS` | Anthropic API 出口 | `198.51.x.x`（US · 85/100） |
| `WARN` | RDAP 双 ISP 核验 | 数据中心 / 机房段 |
| `PASS` | Radar 与 /24 邻居 | 人类占比 78% · 0 异常邻居 |
| ... | ... | 共 12 项（A/B/C/D 四组完整输出） |

> 由 [ipqc-cli](https://github.com/bozhouDev/ipqc-cli) 生成 · [Claude IP 检测与 9 维环境排查 · ipqc.cc/claude](https://ipqc.cc/claude) · 仅反映网络与公开 IP 信号（账号历史、支付资料与使用行为另算）
```

### 2. 终端文本摘要与 12 项体检清单（`ipqc doctor --mask`）

```text
ipqc-cli v0.2.0 — doctor

  Target IP   : 198.51.x.x
  Purity Score: 85/100（纯净）
  ...

  Claude Code 终端 12 项体检清单（已测 12/12 · 异常 1）
    A. 出口与深层证据
      ✓ Anthropic API 出口     : 198.51.x.x (US · 85/100)
      ⚠ RDAP 双 ISP 核验       : 数据中心/机房段
      ✓ Radar 与 /24 邻居      : 人类占比 78% · /24 异常邻居 0
    B. 终端分流与双栈路由
      ✓ 四域名出口一致性       : 4/4 一致 (198.51.x.x)
      ℹ TUN vs 环境变量代理    : 出口一致（系统 TUN 或直连）
      ✓ 终端 IPv6 双栈         : 未检测到公网 IPv6 出站
    C. 本地环境变量与时钟
      ✓ 代理与官方端点变量     : HTTPS_PROXY, NO_PROXY · 官方端点
      ✓ NO_PROXY 本地回调安全  : 包含 localhost / 127.0.0.1
      ✓ 系统时区与时钟偏差     : America/Los_Angeles · 偏差 0s
    D. 接口连通、状态与网页联动
      ✓ api.anthropic.com 探活 : 可达 (HTTP 401 · 142ms)
      ✓ Claude 官方服务状态    : 正常 (none)
      ℹ 网页 21 项联合体检     : 运行 --link <token> 点亮 ipqc.cc/claude

  Guard       : WARN
    - [WARN]  Datacenter / cloud ASN detected
```

---

## 全部命令与参数

| 参数 / 子命令 | 说明 |
| --- | --- |
| `ipqc` / `ipqc check` | 检查当前终端出口 IP 纯净度评分及主流 AI 接口连通性 |
| `ipqc claude` / `ipqc doctor` | 运行 Claude Code 终端 12 项深度体检清单（4 组分项核查 + 守卫结论） |
| `ipqc hook` | 为 Claude Code `SessionStart` 优化的单行紧凑摘要（支持缓存） |
| `ipqc <ip>` | 查询指定 IPv4 或 IPv6 地址的纯净度报告 |
| `--link <token>` | 通过 `POST /api/cli-session/<token>` 深度同步终端体检到 [ipqc.cc/claude](https://ipqc.cc/claude) 与 [ipqc.cc/cli](https://ipqc.cc/cli)（自动兼容旧版回退） |
| `--md` | 输出 Markdown 评测卡（含 12 项体检表；默认中文，支持 `--lang en` 切换英文） |
| `--json` | 输出结构化 JSON（配合 `--mask` 时同步脱敏 IP、CIDR、PTR、`deep`、`doctor` 与 `traces`） |
| `--mask` | 脱敏输出中的 IP 地址与 PTR 主机名前缀（例如 `198.51.x.x`、`2001:db8::xxxx`） |
| `--lang <zh\|en>` | 设置体检清单、Markdown、联动提示与证据不足标签语言（默认 `zh`） |
| `--strict` | 遇到 HTTP 403 / Tor / DROP / 低于最低分或 `--link` 不一致时以退出码 `2` 阻断 |
| `--min-score <0-100>` | 配合 `--strict` 设定最低可接受纯净度分数 |
| `--no-cache` | 跳过本地 15 分钟缓存 |
| `--refresh` | 携带 `?refresh=1` 触发 `ipqc.cc` 上游刷新（受上游限频保护） |
| `--offline` | 仅读取 `ipqc.cc` 离线库缓存，降低查询延迟 |

---

## 隐私、缓存与边界声明

- **本地缓存降噪**：结果默认按「模式 + 出口 IP + `claude.ai` 出口 IP」隔离缓存在 `~/.cache/ipqc-cli/cache.json`（TTL **15 分钟**），避免频繁触发 Claude Code 会话时重复请求外部 API，同时在出口 IP 切换后立即失效重测。
- **绝不泄露本地凭证或代理密码**：环境变量体检仅检查 `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` / `NO_PROXY` / `ANTHROPIC_BASE_URL` / `ANTHROPIC_API_KEY` / `ANTHROPIC_AUTH_TOKEN` 是否存在及其协议前缀或安全布尔状态，**绝不保存、输出或上传任何密钥、Token、密码或自定义 URL 原文**。
- **安全的直连对比边界**：用于识别 TUN 与环境变量代理的直连（不经代理）探测**严格限定仅请求 `ipqc.cc/api/whoami?f=ip`**，代码中硬性禁止对任何 `anthropic.com`、`claude.ai` 或 `claude.com` 域名发起无代理直连。
- **客观评估边界**：本工具仅反映**网络传输层与公开 IP 历史信誉信号**（ASN 归属、RDAP、黑名单、PTR、可达性状态码与本地代理/时钟配置），不代表、也无法推断任何账号自身历史、注册资料、支付方式或使用行为合规状态。
- **数据源致谢**：IP 地理定位、ASN 及公开威胁情报由 [ipqc.cc](https://ipqc.cc/)（[公开规则说明](https://ipqc.cc/methodology)）聚合提供，其中部分离线库包含 DB-IP Lite 数据（依据 CC BY 4.0 许可署名）。

---

## 本地开发与测试

```bash
git clone https://github.com/bozhouDev/ipqc-cli.git
cd ipqc-cli
npm test
```

使用原生 `node --test`，在 Node.js 18 / 20 / 22 均可直接运行，无构建步骤。MIT License。
