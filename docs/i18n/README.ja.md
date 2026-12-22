<div align="center">

# fuxkANT

**Anthropic（ARIN `AP-2440`）の全ネットワーク資産・クローラー・クラウドエージェントブラウザ・CLI・デスクトップ内蔵ブラウザを遮断するための、包括的かつ自動同期対応の L3/L4・L7 ファイアウォール／リバースプロキシ／WAF／`robots.txt` ルール集。**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](../../LICENSE)
[![CI](https://github.com/DejavuMoe/fuxkANT/actions/workflows/ci.yml/badge.svg)](../../.github/workflows/ci.yml)

[English](../../README.md) | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | **日本語** | [한국어](./README.ko.md) | [Español](./README.es.md) | [Français](./README.fr.md) | [Deutsch](./README.de.md) | [Português](./README.pt-BR.md) | [Русский](./README.ru.md) | [العربية](./README.ar.md) | [हिन्दी](./README.hi.md)

</div>

---

## なぜ `fuxkANT` が必要なのか？

`AS399358` や `ClaudeBot` のみをブロックしても、Anthropic 関連トラフィックの大半はすり抜けます：

1. **ASN は 1 つではなく 5 つ**：ARIN OrgID `AP-2440`（*Anthropic, PBC*）配下には **5 つの ASN**（`AS399358`、`AS60808`、`AS4167`、`AS400243`、`AS401551`）が存在します。`AS60808` は `209.249.57.0/24` を BGP 広告しており（既存リストの大半で見落とされています）、残り 3 つの予備 ASN も WAF エッジ側で事前遮断します。
2. **アクティブ IP の 90.9% は自社 ASN 外から発信**：自社 ASN で広告される IPv4 は 768 個のみで、残り **7,702 個のアクティブ IPv4** は **AWS（`AS16509`）** および **Google Cloud（`AS396982`）**（BYOIP および専用クラスター）から発信されます。`claude.com/crawling/bots.json` とクラウドブラウザ用フィード `claude.com/.well-known/sail` の両方を統合しています。
3. **ローカルクライアントは一般回線 IP を使用**：**Claude Code（`WebFetch`）** や **Claude Desktop / Cowork** 内蔵 Chromium はユーザー端末の回線からアクセスするため、L7 での User-Agent フィルタリングが必須です。
4. **なりすまし対策と Docker バイパス防止**：
   - L7 で全 Claude 系 User-Agent を無条件遮断することで、`ClaudeBot` を装う `/.env`・`/.git` スキャンも同時に排除します。
   - Linux ホストファイアウォール（`nftables`、`ufw`、`iptables`/`ipset`）は **`FORWARD` / `ufw route` / `DOCKER-USER`** にも対応し、Docker/Podman のポートフォワーディングによる `INPUT` 迂回を防止します。
   - 廃止済み GCP `/32` IP や誤検知（フランスの法務 AI 企業 Clerk SAS が運営する `Haiku-SearchBot`）を厳密に除外しています。

---

## 2 つのビルドプロファイル

すべてのルールとリストは [`data/sources.json`](../../data/sources.json) から [`scripts/generate.py`](../../scripts/generate.py) により決定論的に生成されます：

| プロファイル | パス | IPv4 範囲 | IPv6 範囲 | 用途 |
| :--- | :--- | :--- | :--- | :--- |
| **`strict`** *（推奨）* | [`rules/strict/`](../../rules/strict/) / [`lists/strict/`](../../lists/strict/) | **26 CIDR（68,886 IP）** — ARIN スーパーネット（`153.61.0.0/16`, `160.79.104.0/21`）+ `209.249.57.0/24` + `216.73.216.0/22` + GCP `/32` × 22 | **1 スーパーネット（`2607:6bc0::/32`）** | 抜け漏れゼロの完全遮断（新規サブネット割当にも自動対応） |
| **`active-only`** | [`rules/active-only/`](../../rules/active-only/) / [`lists/active-only/`](../../lists/active-only/) | **27 CIDR（8,470 IP）** — `153.61.208.0/20` + `153.61.224.0/22` に絞り込み | **アクティブ `/48` × 3**（`2607:6bc0::/48`, `2607:6bc0:11::/48`, `2607:6bc0:301::/48`） | 現在アクティブなサブネットのみを遮断したい環境向け |

---

## クイックスタート

`active-only` を使う場合は、以下のパスの `strict` を `active-only` に置き換えてください。

### 1. Cloudflare WAF *（Free / Pro / Business / Enterprise 対応）*

- **推奨（Free プラン対応）**：[`rules/strict/cloudflare/waf-custom-rule-inline.txt`](../../rules/strict/cloudflare/waf-custom-rule-inline.txt)（約 1,034 文字・4,096 文字上限内・`matches` 不使用・カスタムルール 1 枠のみ）を **Security → Security rules → Custom rules → Edit expression** に貼り付け、Action を **Block** に設定します。
- **アカウントリスト共有**：ヘッダーなし CSV [`rules/strict/cloudflare/anthropic_sources.csv`](../../rules/strict/cloudflare/anthropic_sources.csv) を `anthropic_sources` としてインポートし、[`rules/strict/cloudflare/waf-custom-rule-list.txt`](../../rules/strict/cloudflare/waf-custom-rule-list.txt) を使用します。
- **Enterprise Bot Management**：[`rules/strict/cloudflare/waf-custom-rule-enterprise.txt`](../../rules/strict/cloudflare/waf-custom-rule-enterprise.txt) を使用します。
- 旧式の *IP Access Rules* は `/21`・`/22`・`/32` を受け付けないため使用しないでください。

### 2. Caddy（v2.8–v2.11+）

```bash
sudo install -d /etc/caddy/snippets
sudo cp rules/strict/caddy/block_anthropic.caddy /etc/caddy/snippets/block_anthropic.caddy
# Caddyfile グローバルブロックに `order abort before handle` を記載（rules/strict/caddy/Caddyfile.example 参照）
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy
```

### 3. Nginx

```bash
sudo cp rules/strict/nginx/00-anthropic-block-maps.conf /etc/nginx/conf.d/
sudo install -d /etc/nginx/snippets
sudo cp rules/strict/nginx/block-anthropic.conf /etc/nginx/snippets/
# 各 server {} の先頭付近に `include /etc/nginx/snippets/block-anthropic.conf;` を追加
sudo nginx -t && sudo systemctl reload nginx
```

### 4. nftables / UFW / iptables / `robots.txt`

```bash
# nftables（推奨：ホスト + Docker/Podman 対応）
sudo install -d /etc/nftables.d
sudo cp rules/strict/nftables/anthropic.nft /etc/nftables.d/anthropic.nft
sudo nft --check --file /etc/nftables.d/anthropic.nft && sudo nft --file /etc/nftables.d/anthropic.nft

# UFW（prepend + route prepend）
sudo bash rules/strict/ufw/block-anthropic-ufw.sh apply

# iptables / ip6tables（ipset O(1) 自動検出 + DOCKER-USER 対応）
sudo bash rules/strict/iptables/block-anthropic-iptables.sh apply
```

ルートドメインおよびすべてのサブドメインの `/robots.txt` に [`rules/robots/robots.txt`](../../rules/robots/robots.txt)（固有名トークン + IETF AIPREF `__usage_ai-training`）を配置してください。

---

## 導入後の動作確認

```bash
curl -i -A "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/153.0.0.0 Safari/537.36" https://your-domain.example/
curl -i -A "Claude-User (claude-code/2.1.84; +https://support.anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.40609.0 Chrome/148.0.7778.280 Safari/537.36" https://your-domain.example/
```

---

## 運用上の注意・コントリビューション・ライセンス

- **サーバーから `api.anthropic.com` へ発信する必要がある場合**：`anthropic.nft` 内の `# ct state established,related accept` のコメントを外すか、Cloudflare/Nginx/Caddy の L7 層のみで遮断してください。
- **プロトコル上の死角**：ユーザーの Chrome 内で動作する Claude in Chrome 拡張機能および Brave Search 経由の検索スニペットは直接の HTTP 層だけでは識別できません。
- **コントリビューション・保守**：[`CONTRIBUTING.md`](../../CONTRIBUTING.md) および [`AGENTS.md`](../../AGENTS.md) を参照してください。
- **ライセンス**：**MIT + NO CLAUDE License（`LicenseRef-MITNC-1.0`）** — 詳細は [`LICENSE`](../../LICENSE)（[the-shop/mitnc](https://github.com/the-shop/mitnc) 準拠）。
