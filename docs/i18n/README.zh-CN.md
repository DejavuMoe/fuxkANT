<div align="center">

# fuxkANT

**全面、可自动同步的 L3/L4 与 L7 防火墙、反向代理、WAF 及 `robots.txt` 封禁规则库，用于阻断 Anthropic（`AP-2440`）全量网络资产、爬虫、云端代理浏览器、CLI 抓取工具及桌面端内置浏览器。**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](../../LICENSE)
[![CI](https://github.com/DejavuMoe/fuxkANT/actions/workflows/ci.yml/badge.svg)](../../.github/workflows/ci.yml)

[English](../../README.md) | **简体中文** | [繁體中文](./README.zh-TW.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Español](./README.es.md) | [Français](./README.fr.md) | [Deutsch](./README.de.md) | [Português](./README.pt-BR.md) | [Русский](./README.ru.md) | [العربية](./README.ar.md) | [हिन्दी](./README.hi.md)

</div>

---

## 为什么选择 `fuxkANT`？

仅封禁 `AS399358` 或 `ClaudeBot` 会漏放绝大多数 Anthropic 相关流量：

1. **5 个 ASN，而非仅 1 个**：Anthropic, PBC 在 ARIN（组织 ID `AP-2440`）名下共持有 **5 个 ASN**（`AS399358`、`AS60808`、`AS4167`、`AS400243`、`AS401551`）。其中 `AS60808` 正在全球活跃广播 `209.249.57.0/24`（社区常见名单普遍遗漏），其余 3 个储备 ASN 亦提前写入 WAF 边缘规则以实现零延迟防御。
2. **90.9% 的活跃 IP 脱离自有 ASN 广播**：Anthropic 自有 ASN 仅宣告 768 个 IPv4 地址，其余 **7,702 个活跃 IPv4 地址**由 **AWS（`AS16509`）** 与 **Google Cloud（`AS396982`）** 承载或 BYOIP 代播，涵盖 `claude.com/crawling/bots.json` 与云端托管浏览器源 `claude.com/.well-known/sail`（两者零重叠）。
3. **本地客户端使用终端用户宽带 IP**：**Claude Code（`WebFetch`）** 与 **Claude Desktop / Cowork** 内置 Chromium 浏览器通过家庭或企业网络发起请求，必须在 L7 层结合 User-Agent 指纹联合拦截。
4. **纵深防护与避坑设计**：
   - L7 无条件拦截全系 Claude User-Agent，可顺带阻断冒充 `ClaudeBot` 扫描 `/.env`、`/.git`、`/.claude/settings.json` 的恶意探测。
   - Linux 主机防火墙规则（`nftables`、`ufw`、`iptables`/`ipset`）同步挂载 **`FORWARD` / `ufw route` / `DOCKER-USER`**，彻底堵住 Docker/Podman 端口映射绕过 `INPUT` 链的漏洞。
   - 严格剔除已退役的 GCP `/32` 弹性 IP 及与 Anthropic 无关的误判项（如由法国法律 AI 公司 Clerk SAS 运营的 `Haiku-SearchBot`）。

---

## 两套自动构建配置（Profile）

所有规则与纯文本名单均由 [`data/sources.json`](../../data/sources.json) 经 [`scripts/generate.py`](../../scripts/generate.py) 确定性编译生成：

| 模式 | 目录 | IPv4 覆盖规模 | IPv6 覆盖规模 | 适用场景 |
| :--- | :--- | :--- | :--- | :--- |
| **`strict`** *（推荐）* | [`rules/strict/`](../../rules/strict/) / [`lists/strict/`](../../lists/strict/) | **26 条 CIDR（68,886 个 IP）** — 完整 ARIN `AP-2440` 超网（`153.61.0.0/16`、`160.79.104.0/21`）+ `209.249.57.0/24` + `216.73.216.0/22` + 22 个 GCP `/32` | **1 个 `/32` 超网（`2607:6bc0::/32`）** | 零盲区封禁；Anthropic 在自有 ARIN 超网内启用新子网时自动零时差拦截 |
| **`active-only`** | [`rules/active-only/`](../../rules/active-only/) / [`lists/active-only/`](../../lists/active-only/) | **27 条 CIDR（8,470 个 IP）** — 将 `153.61.0.0/16` 收窄为 `153.61.208.0/20` + `153.61.224.0/22` | **3 个活跃 `/48`**（`2607:6bc0::/48`、`2607:6bc0:11::/48`、`2607:6bc0:301::/48`） | 仅需封禁当前活跃宣告/文档声明子网的环境 |

---

## 快速部署（复制即用）

如需使用精简活跃子网模式，将下方路径中的 `strict` 替换为 `active-only` 即可。

### 1. Cloudflare WAF *（Free / Pro / Business / Enterprise 全套餐）*

- **推荐（全套餐通用，含 Free 免费版）**：复制 [`rules/strict/cloudflare/waf-custom-rule-inline.txt`](../../rules/strict/cloudflare/waf-custom-rule-inline.txt)（约 1,034 字符，远低于 4,096 字符上限，不使用付费 `matches` 运算符，仅占 1 条自定义规则配额）。
  - 在域名面板打开 **Security → Security rules → Create rule → Custom rules → Edit expression**，粘贴表达式并将动作设为 **Block**。
- **多站点共享账号列表**：将无表头 CSV [`rules/strict/cloudflare/anthropic_sources.csv`](../../rules/strict/cloudflare/anthropic_sources.csv) 导入名为 `anthropic_sources` 的自定义 IP 列表（**Manage Account → Configurations → Lists**），再使用 [`rules/strict/cloudflare/waf-custom-rule-list.txt`](../../rules/strict/cloudflare/waf-custom-rule-list.txt)。
- **Enterprise Bot Management**：使用 [`rules/strict/cloudflare/waf-custom-rule-enterprise.txt`](../../rules/strict/cloudflare/waf-custom-rule-enterprise.txt)（包含 Bot ID `33563859`、`33564301`、`33564303`）。
- **切勿**使用旧版 *IP Access Rules*（该接口拒绝 `/21`、`/22`、`/32` 子网）。

### 2. Caddy（v2.8–v2.11+）

```bash
sudo install -d /etc/caddy/snippets
sudo cp rules/strict/caddy/block_anthropic.caddy /etc/caddy/snippets/block_anthropic.caddy
```

在 `/etc/caddy/Caddyfile` 顶部全局块声明 `order abort before handle`（参考 [`rules/strict/caddy/Caddyfile.example`](../../rules/strict/caddy/Caddyfile.example)），并在站点块中 `import block_anthropic`，然后校验并重载：

```bash
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

### 3. Nginx

```bash
sudo cp rules/strict/nginx/00-anthropic-block-maps.conf /etc/nginx/conf.d/
sudo install -d /etc/nginx/snippets
sudo cp rules/strict/nginx/block-anthropic.conf /etc/nginx/snippets/
```

在每个 `server {}` 块顶部添加 `include /etc/nginx/snippets/block-anthropic.conf;`，然后执行：

```bash
sudo nginx -t && sudo systemctl reload nginx
```

### 4. nftables *（推荐 Linux 主机防火墙 — 同时防护宿主机与 Docker/Podman）*

```bash
sudo install -d /etc/nftables.d
sudo cp rules/strict/nftables/anthropic.nft /etc/nftables.d/anthropic.nft
sudo nft --check --file /etc/nftables.d/anthropic.nft
sudo nft --file /etc/nftables.d/anthropic.nft
```

持久化：在 `/etc/nftables.conf` 末尾添加 `include "/etc/nftables.d/anthropic.nft"` 并启用 `sudo systemctl enable --now nftables`。随时可一键回滚：`sudo nft delete table inet block_anthropic`。

### 5. UFW *（Ubuntu / Debian）*

```bash
sudo bash rules/strict/ufw/block-anthropic-ufw.sh apply
# 一键卸载：
sudo bash rules/strict/ufw/block-anthropic-ufw.sh remove
```

使用 `ufw prepend deny` 与 `ufw route prepend deny` 确保封禁规则位于既有放行规则之前。

### 6. iptables / ip6tables *（优先 `ipset` O(1) 原子交换 + `DOCKER-USER`）*

```bash
sudo bash rules/strict/iptables/block-anthropic-iptables.sh apply
# 一键卸载：
sudo bash rules/strict/iptables/block-anthropic-iptables.sh remove
```

自动检测 `ipset` 并以 `hash:net` + `ipset swap` 原子热更新；无 `ipset` 时自动回退至独立 `ANTHROPIC_BLOCK` / `ANTHROPIC_BLOCK6` 子链，同时挂载 `INPUT`、`FORWARD` 与 `DOCKER-USER`。

### 7. 协议层拒绝声明（`robots.txt` + IETF AIPREF）

将 [`rules/robots/robots.txt`](../../rules/robots/robots.txt) 部署至主域名及**每个独立子域名**的 `/robots.txt`。同时列出全部具名爬虫/代理标识符与 IETF AIPREF 通用训练禁令 `__usage_ai-training`，避免具名分组优先级覆盖隐患。

---

## 运维注意事项与已知盲区

- **本机主动调用 `api.anthropic.com` 的冲突**：`160.79.104.0/21`、`153.61.0.0/16` 与 `2607:6bc0::/32` 包含 Anthropic API 入站地址。若服务器仍需主动单向调用 Claude API，请取消 `anthropic.nft` 中的 `# ct state established,related accept` 注释，或仅在 Cloudflare/Nginx/Caddy 层执行入站拦截。
- **位于 CDN 或反代之后**：请配置 Caddy 的 `trusted_proxies` 或 Nginx 的 `ngx_http_realip_module`，确保匹配的是真实访客 IP。
- **RFC 9309（`robots.txt`）**：使用静默断连（`DROP` / Nginx `444` / Caddy `abort`）可避免返回 `403` 时触发合规爬虫将站点视为无限制的协议陷阱。
- **协议层无法直接识别的间接通道**：
  - **Claude in Chrome 浏览器扩展**：复用终端用户的家庭宽带 IP 与原生 Chrome UA，HTTP 层无法与人工访问区分。
  - **第三方搜索引擎（Brave Search）**：Claude 联网检索调用 Brave Search 作为子处理器；如需彻底阻断搜索摘要引用，还需配合常规搜索引擎 `noindex` / `Googlebot` 限制。

---

## 部署后自检命令

部署完成后执行以下 4 条验收命令（Nginx/Caddy 预期返回 `Empty reply from server`，Cloudflare 预期返回 `HTTP 403`）：

```bash
# 1. 官方预训练爬虫 (ClaudeBot)
curl -i -A "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" https://your-domain.example/

# 2. 云端托管代理浏览器 (Claude-Agent)
curl -i -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/153.0.0.0 Safari/537.36" https://your-domain.example/

# 3. 本地开发者 CLI (Claude Code WebFetch)
curl -i -A "Claude-User (claude-code/2.1.84; +https://support.anthropic.com)" https://your-domain.example/

# 4. Claude Desktop / Cowork 桌面内置浏览器
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.40609.0 Chrome/148.0.7778.280 Safari/537.36" https://your-domain.example/
```

查看 Linux 主机实时丢包计数器：`sudo nft list table inet block_anthropic` 或 `sudo iptables -L -v -n`。

---

## 贡献与维护

- **贡献指南**：参阅 [`CONTRIBUTING.md`](../../CONTRIBUTING.md)（更新 IP 段/ASN、新增 User-Agent、扩展新防火墙平台、维护多语言翻译）。
- **维护与 Agent 规范**：参阅 [`AGENTS.md`](../../AGENTS.md)。

## 许可证

本项目采用 **MIT + NO CLAUDE License（`LicenseRef-MITNC-1.0`）** 开源，详见 [`LICENSE`](../../LICENSE)（基于 [the-shop/mitnc](https://github.com/the-shop/mitnc)）。
