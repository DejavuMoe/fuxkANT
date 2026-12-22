<div align="center">

# fuxkANT

**Anthropic(`AP-2440`) 전체 네트워크 자산, 크롤러, 클라우드 에이전트 브라우저, CLI 도구 및 데스크톱 내장 브라우저를 차단하는 포괄적 자동 동기화 L3/L4 및 L7 방화벽·리버스 프록시·WAF·`robots.txt` 규칙 저장소.**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](../../LICENSE)
[![CI](https://github.com/DejavuMoe/fuxkANT/actions/workflows/ci.yml/badge.svg)](../../.github/workflows/ci.yml)

[English](../../README.md) | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | [日本語](./README.ja.md) | **한국어** | [Español](./README.es.md) | [Français](./README.fr.md) | [Deutsch](./README.de.md) | [Português](./README.pt-BR.md) | [Русский](./README.ru.md) | [العربية](./README.ar.md) | [हिन्दी](./README.hi.md)

</div>

---

## 왜 `fuxkANT`인가?

`AS399358`이나 `ClaudeBot`만 차단하면 대부분의 Anthropic 트래픽을 놓치게 됩니다:

1. **1개가 아닌 5개의 ASN**: ARIN 조직 ID `AP-2440`(*Anthropic, PBC*)에는 **5개의 ASN**(`AS399358`, `AS60808`, `AS4167`, `AS400243`, `AS401551`)이 등록되어 있습니다. `AS60808`은 `209.249.57.0/24`를 활성 광고 중이며(기존 커뮤니티 목록에서 자주 누락됨), 나머지 3개의 예비 ASN도 WAF 엣지에서 선제 차단합니다.
2. **활성 IP의 90.9%가 자체 ASN 외부에서 운영**: 자체 ASN은 IPv4 768개만 광고하며, 나머지 **7,702개의 활성 IPv4**는 **AWS(`AS16509`)**와 **Google Cloud(`AS396982`)**를 통해 광고됩니다. 공식 `claude.com/crawling/bots.json`과 클라우드 브라우저 피드 `claude.com/.well-known/sail`을 모두 통합했습니다.
3. **로컬 클라이언트는 일반 사용자 IP 사용**: **Claude Code(`WebFetch`)**와 **Claude Desktop / Cowork** 내장 브라우저는 사용자 가정/기업 회선에서 요청을 보내므로 L7 User-Agent 차단이 필수입니다.
4. **스푸핑 차단 및 Docker 우회 방지**:
   - L7에서 모든 Claude User-Agent를 차단하여 `ClaudeBot`을 사칭하는 `/.env`, `/.git` 자격 증명 스캐너도 함께 막습니다.
   - `nftables`, `ufw`, `iptables`/`ipset` 규칙은 **`FORWARD` / `ufw route` / `DOCKER-USER`**를 모두 포함하여 Docker/Podman 포트 매핑이 `INPUT` 체인을 우회하는 문제를 차단합니다.
   - 퇴역한 GCP `/32` IP 및 Anthropic과 무관한 오탐(`Haiku-SearchBot`, 프랑스 Clerk SAS 운영)을 엄격히 제외합니다.

---

## 두 가지 빌드 프로필

모든 규칙과 목록은 [`data/sources.json`](../../data/sources.json)에서 [`scripts/generate.py`](../../scripts/generate.py)로 결정론적으로 생성됩니다:

| 프로필 | 경로 | IPv4 범위 | IPv6 범위 | 추천 대상 |
| :--- | :--- | :--- | :--- | :--- |
| **`strict`** *(권장)* | [`rules/strict/`](../../rules/strict/) / [`lists/strict/`](../../lists/strict/) | **26개 CIDR (68,886 IP)** — 전체 ARIN 슈퍼넷(`153.61.0.0/16`, `160.79.104.0/21`) + `209.249.57.0/24` + `216.73.216.0/22` + GCP `/32` 22개 | **1개 슈퍼넷 (`2607:6bc0::/32`)** | 사각지대 없는 완전 차단 |
| **`active-only`** | [`rules/active-only/`](../../rules/active-only/) / [`lists/active-only/`](../../lists/active-only/) | **27개 CIDR (8,470 IP)** — `153.61.208.0/20` + `153.61.224.0/22`로 축소 | **활성 `/48` 3개** (`2607:6bc0::/48`, `2607:6bc0:11::/48`, `2607:6bc0:301::/48`) | 현재 활성 서브넷만 차단하려는 환경 |

---

## 빠른 시작

`active-only` 모드를 사용하려면 아래 경로의 `strict`를 `active-only`로 바꾸세요.

### 1. Cloudflare WAF *(Free, Pro, Business, Enterprise 지원)*

- **권장(Free 플랜 포함)**: [`rules/strict/cloudflare/waf-custom-rule-inline.txt`](../../rules/strict/cloudflare/waf-custom-rule-inline.txt)(약 1,034자, 4,096자 제한 미만, `matches` 미사용, Custom Rule 1개만 사용)을 **Security → Security rules → Custom rules → Edit expression**에 붙여넣고 Action을 **Block**으로 설정하세요.
- **계정 공유 IP 목록**: 헤더 없는 CSV [`rules/strict/cloudflare/anthropic_sources.csv`](../../rules/strict/cloudflare/anthropic_sources.csv)를 `anthropic_sources` 목록으로 가져온 뒤 [`rules/strict/cloudflare/waf-custom-rule-list.txt`](../../rules/strict/cloudflare/waf-custom-rule-list.txt)를 적용하세요.
- **Enterprise Bot Management**: [`rules/strict/cloudflare/waf-custom-rule-enterprise.txt`](../../rules/strict/cloudflare/waf-custom-rule-enterprise.txt)를 사용하세요.
- 구형 *IP Access Rules*는 `/21`, `/22`, `/32`를 거부하므로 사용하지 마세요.

### 2. Caddy / Nginx / Linux 방화벽 / `robots.txt`

```bash
# Caddy (Caddyfile 전역 블록에 `order abort before handle` 필수 — rules/strict/caddy/Caddyfile.example 참조)
sudo install -d /etc/caddy/snippets
sudo cp rules/strict/caddy/block_anthropic.caddy /etc/caddy/snippets/block_anthropic.caddy
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy

# Nginx (각 server {} 상단에 `include /etc/nginx/snippets/block-anthropic.conf;` 추가)
sudo cp rules/strict/nginx/00-anthropic-block-maps.conf /etc/nginx/conf.d/
sudo install -d /etc/nginx/snippets && sudo cp rules/strict/nginx/block-anthropic.conf /etc/nginx/snippets/
sudo nginx -t && sudo systemctl reload nginx

# nftables (권장: 호스트 + Docker/Podman 보호)
sudo install -d /etc/nftables.d && sudo cp rules/strict/nftables/anthropic.nft /etc/nftables.d/anthropic.nft
sudo nft --check --file /etc/nftables.d/anthropic.nft && sudo nft --file /etc/nftables.d/anthropic.nft

# UFW / iptables
sudo bash rules/strict/ufw/block-anthropic-ufw.sh apply
sudo bash rules/strict/iptables/block-anthropic-iptables.sh apply
```

루트 도메인 및 모든 서브도메인의 `/robots.txt`에 [`rules/robots/robots.txt`](../../rules/robots/robots.txt)(모든 개별 토큰 + `__usage_ai-training`)를 배포하세요.

---

## 배포 후 검증 명령어

```bash
curl -i -A "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/153.0.0.0 Safari/537.36" https://your-domain.example/
curl -i -A "Claude-User (claude-code/2.1.84; +https://support.anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.40609.0 Chrome/148.0.7778.280 Safari/537.36" https://your-domain.example/
```

---

## 운영 참고사항, 기여 및 라이선스

- 서버에서 `api.anthropic.com`으로 아웃바운드 호출이 필요한 경우 `anthropic.nft`의 `# ct state established,related accept` 주석을 해제하거나 L7 계층에서만 차단하세요.
- Claude in Chrome 확장 프로그램(사용자 일반 IP/Chrome UA) 및 Brave Search 검색 스니펫은 직접 HTTP 계층만으로 식별할 수 없습니다.
- **기여 및 유지보수**: [`CONTRIBUTING.md`](../../CONTRIBUTING.md) 및 [`AGENTS.md`](../../AGENTS.md)를 참고하세요.
- **라이선스**: **MIT + NO CLAUDE License (`LicenseRef-MITNC-1.0`)** — [`LICENSE`](../../LICENSE) 참조([the-shop/mitnc](https://github.com/the-shop/mitnc) 기반).
