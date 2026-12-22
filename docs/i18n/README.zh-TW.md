<div align="center">

# fuxkANT

**全面、可自動同步的 L3/L4 與 L7 防火牆、反向代理、WAF 及 `robots.txt` 封鎖規則庫，用於阻斷 Anthropic（`AP-2440`）全量網路資產、爬蟲、雲端代理瀏覽器、CLI 擷取工具及桌面端內建瀏覽器。**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](../../LICENSE)
[![CI](https://github.com/DejavuMoe/fuxkANT/actions/workflows/ci.yml/badge.svg)](../../.github/workflows/ci.yml)

[English](../../README.md) | [简体中文](./README.zh-CN.md) | **繁體中文** | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Español](./README.es.md) | [Français](./README.fr.md) | [Deutsch](./README.de.md) | [Português](./README.pt-BR.md) | [Русский](./README.ru.md) | [العربية](./README.ar.md) | [हिन्दी](./README.hi.md)

</div>

---

## 為什麼選擇 `fuxkANT`？

僅封鎖 `AS399358` 或 `ClaudeBot` 會遺漏絕大多數 Anthropic 相關流量：

1. **5 個 ASN，而非僅 1 個**：Anthropic, PBC 在 ARIN（組織 ID `AP-2440`）名下共持有 **5 個 ASN**（`AS399358`、`AS60808`、`AS4167`、`AS400243`、`AS401551`）。其中 `AS60808` 正在全球活躍廣播 `209.249.57.0/24`（常見社群清單普遍遺漏），其餘 3 個儲備 ASN 亦預先寫入 WAF 邊緣規則以實現零延遲防禦。
2. **90.9% 的活躍 IP 脫離自有 ASN 廣播**：Anthropic 自有 ASN 僅宣告 768 個 IPv4 位址，其餘 **7,702 個活躍 IPv4 位址**由 **AWS（`AS16509`）** 與 **Google Cloud（`AS396982`）** 承載或透過 BYOIP 代播，涵蓋 `claude.com/crawling/bots.json` 與雲端託管瀏覽器來源 `claude.com/.well-known/sail`（兩者零重疊）。
3. **本機用戶端使用終端使用者寬頻 IP**：**Claude Code（`WebFetch`）** 與 **Claude Desktop / Cowork** 內建 Chromium 瀏覽器透過家庭或企業網路發起請求，必須於 L7 層結合 User-Agent 指紋聯合攔截。
4. **縱深防護與工程避坑設計**：
   - L7 無條件攔截全系 Claude User-Agent，同時阻斷冒充 `ClaudeBot` 掃描 `/.env`、`/.git`、`/.claude/settings.json` 的惡意探測。
   - Linux 主機防火牆規則（`nftables`、`ufw`、`iptables`/`ipset`）同步掛載 **`FORWARD` / `ufw route` / `DOCKER-USER`**，防堵 Docker/Podman 連接埠轉發繞過 `INPUT` 鏈的漏洞。
   - 嚴格剔除已退役的 GCP `/32` 彈性 IP 及與 Anthropic 無關的誤判項目（例如由法國法律 AI 公司 Clerk SAS 營運的 `Haiku-SearchBot`）。

---

## 兩套自動建置設定檔（Profile）

所有規則與純文字清單均由 [`data/sources.json`](../../data/sources.json) 透過 [`scripts/generate.py`](../../scripts/generate.py) 確定性編譯產生：

| 模式 | 目錄 | IPv4 涵蓋規模 | IPv6 涵蓋規模 | 適用情境 |
| :--- | :--- | :--- | :--- | :--- |
| **`strict`** *（推薦）* | [`rules/strict/`](../../rules/strict/) / [`lists/strict/`](../../lists/strict/) | **26 條 CIDR（68,886 個 IP）** — 完整 ARIN `AP-2440` 超網（`153.61.0.0/16`、`160.79.104.0/21`）+ `209.249.57.0/24` + `216.73.216.0/22` + 22 個 GCP `/32` | **1 個 `/32` 超網（`2607:6bc0::/32`）** | 零盲區封鎖；當 Anthropic 於自有 ARIN 超網內啟用新子網時自動即時攔截 |
| **`active-only`** | [`rules/active-only/`](../../rules/active-only/) / [`lists/active-only/`](../../lists/active-only/) | **27 條 CIDR（8,470 個 IP）** — 將 `153.61.0.0/16` 收斂為 `153.61.208.0/20` + `153.61.224.0/22` | **3 個活躍 `/48`**（`2607:6bc0::/48`、`2607:6bc0:11::/48`、`2607:6bc0:301::/48`） | 僅需封鎖目前活躍宣告／官方文件聲明子網的環境 |

---

## 快速部署

若偏好精簡活躍子網模式，將以下路徑中的 `strict` 替換為 `active-only` 即可。

### 1. Cloudflare WAF *（Free / Pro / Business / Enterprise 全方案）*

- **推薦（全方案通用，含 Free 免費版）**：複製 [`rules/strict/cloudflare/waf-custom-rule-inline.txt`](../../rules/strict/cloudflare/waf-custom-rule-inline.txt)（約 1,034 字元，遠低於 4,096 字元上限，不使用付費 `matches` 運算子，僅佔 1 條自訂規則額度）。
  - 前往 **Security → Security rules → Create rule → Custom rules → Edit expression**，貼上運算式並將動作設為 **Block**。
- **多站點共用帳號清單**：將無標題列 CSV [`rules/strict/cloudflare/anthropic_sources.csv`](../../rules/strict/cloudflare/anthropic_sources.csv) 匯入名為 `anthropic_sources` 的自訂 IP 清單，再搭配 [`rules/strict/cloudflare/waf-custom-rule-list.txt`](../../rules/strict/cloudflare/waf-custom-rule-list.txt)。
- **Enterprise Bot Management**：使用 [`rules/strict/cloudflare/waf-custom-rule-enterprise.txt`](../../rules/strict/cloudflare/waf-custom-rule-enterprise.txt)。
- 請**勿**使用舊版 *IP Access Rules*（該介面不支援 `/21`、`/22`、`/32` 子網）。

### 2. Caddy（v2.8–v2.11+）

```bash
sudo install -d /etc/caddy/snippets
sudo cp rules/strict/caddy/block_anthropic.caddy /etc/caddy/snippets/block_anthropic.caddy
# 在 /etc/caddy/Caddyfile 全域區塊加入 `order abort before handle`（參考 rules/strict/caddy/Caddyfile.example）
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

### 3. Nginx

```bash
sudo cp rules/strict/nginx/00-anthropic-block-maps.conf /etc/nginx/conf.d/
sudo install -d /etc/nginx/snippets
sudo cp rules/strict/nginx/block-anthropic.conf /etc/nginx/snippets/
# 於每個 server {} 區塊頂部加入：include /etc/nginx/snippets/block-anthropic.conf;
sudo nginx -t && sudo systemctl reload nginx
```

### 4. nftables *（推薦 Linux 主機防火牆）*

```bash
sudo install -d /etc/nftables.d
sudo cp rules/strict/nftables/anthropic.nft /etc/nftables.d/anthropic.nft
sudo nft --check --file /etc/nftables.d/anthropic.nft
sudo nft --file /etc/nftables.d/anthropic.nft
```

### 5. UFW 與 iptables / ip6tables

```bash
# UFW (prepend + route prepend)
sudo bash rules/strict/ufw/block-anthropic-ufw.sh apply

# iptables / ip6tables (自動偵測 ipset O(1) 原子交換 + DOCKER-USER)
sudo bash rules/strict/iptables/block-anthropic-iptables.sh apply
```

### 6. 協議層拒絕聲明（`robots.txt` + IETF AIPREF）

將 [`rules/robots/robots.txt`](../../rules/robots/robots.txt) 部署於主網域及**每一個子網域**的 `/robots.txt`，並列所有具名識別符與 `__usage_ai-training`。

---

## 部署後驗證指令

```bash
curl -i -A "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/153.0.0.0 Safari/537.36" https://your-domain.example/
curl -i -A "Claude-User (claude-code/2.1.84; +https://support.anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.40609.0 Chrome/148.0.7778.280 Safari/537.36" https://your-domain.example/
```

---

## 維運須知、貢獻與授權

- **本機呼叫 Claude API 衝突**：若主機需主動呼叫 `api.anthropic.com`，請取消 `anthropic.nft` 中的 `# ct state established,related accept` 註解，或僅於 L7 層攔截入站流量。
- **已知盲區**：Claude in Chrome 擴充功能（共用使用者瀏覽器與住宅 IP）以及 Brave Search 第三方索引摘要無法於直接 HTTP 層區分。
- **貢獻與維護**：請參閱 [`CONTRIBUTING.md`](../../CONTRIBUTING.md) 與 [`AGENTS.md`](../../AGENTS.md)。
- **授權條款**：採用 **MIT + NO CLAUDE License（`LicenseRef-MITNC-1.0`）**，詳見 [`LICENSE`](../../LICENSE)（基於 [the-shop/mitnc](https://github.com/the-shop/mitnc)）。
