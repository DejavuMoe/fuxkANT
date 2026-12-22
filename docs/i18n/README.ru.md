<div align="center">

# fuxkANT

**Комплексный самообновляемый набор правил L3/L4 и L7 (межсетевые экраны, обратные прокси, WAF и `robots.txt`) для блокировки инфраструктуры Anthropic (`AP-2440`), краулеров, облачных агентных браузеров, CLI-инструментов и встроенных десктоп-браузеров.**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](../../LICENSE)
[![CI](https://github.com/DejavuMoe/fuxkANT/actions/workflows/ci.yml/badge.svg)](../../.github/workflows/ci.yml)

[English](../../README.md) | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Español](./README.es.md) | [Français](./README.fr.md) | [Deutsch](./README.de.md) | [Português](./README.pt-BR.md) | **Русский** | [العربية](./README.ar.md) | [हिन्दी](./README.hi.md)

</div>

---

## Почему `fuxkANT`?

Блокировка только `AS399358` или `ClaudeBot` пропускает большую часть трафика Anthropic:

1. **5 ASN, а не 1**: В ARIN под OrgID `AP-2440` (*Anthropic, PBC*) зарегистрировано **5 ASN** (`AS399358`, `AS60808`, `AS4167`, `AS400243`, `AS401551`). `AS60808` активно анонсирует `209.249.57.0/24` (часто отсутствует в существующих списках), а 3 резервных ASN заранее добавлены в правила WAF.
2. **90,9% активных IP работают вне собственных ASN**: Собственные ASN анонсируют лишь 768 IPv4-адресов; остальные **7 702 активных IPv4-адреса** анонсируются через **AWS (`AS16509`)** и **Google Cloud (`AS396982`)**, включая `claude.com/crawling/bots.json` и фид облачного браузера `claude.com/.well-known/sail`.
3. **Локальные клиенты используют домашние/корпоративные IP**: **Claude Code (`WebFetch`)** и встроенный браузер **Claude Desktop / Cowork** отправляют запросы с пользовательских сетей и требуют фильтрации на уровне L7 по User-Agent.
4. **Эшелонированная защита и закрытие обхода через Docker**:
   - Безусловная L7-блокировка User-Agent одновременно отсекает вредоносные сканеры, подделывающие `ClaudeBot` для поиска `/.env`, `/.git` и `/.claude/settings.json`.
   - Правила `nftables`, `ufw` и `iptables`/`ipset` охватывают **`FORWARD` / `ufw route` / `DOCKER-USER`**, закрывая обход цепочки `INPUT` контейнерами Docker/Podman.
   - Выведенные из эксплуатации GCP `/32` IP и ложные срабатывания вроде `Haiku-SearchBot` (принадлежит Clerk SAS, не связан с Anthropic) строго исключены.

---

## Два профиля сборки

Все правила и списки детерминированно генерируются из [`data/sources.json`](../../data/sources.json) скриптом [`scripts/generate.py`](../../scripts/generate.py):

| Профиль | Путь | Покрытие IPv4 | Покрытие IPv6 | Назначение |
| :--- | :--- | :--- | :--- | :--- |
| **`strict`** *(Рекомендуется)* | [`rules/strict/`](../../rules/strict/) / [`lists/strict/`](../../lists/strict/) | **26 CIDR (68 886 IP)** — полные суперсети ARIN (`153.61.0.0/16`, `160.79.104.0/21`) + `209.249.57.0/24` + `216.73.216.0/22` + 22 GCP `/32` | **1 суперсеть (`2607:6bc0::/32`)** | Блокировка без слепых зон |
| **`active-only`** | [`rules/active-only/`](../../rules/active-only/) / [`lists/active-only/`](../../lists/active-only/) | **27 CIDR (8 470 IP)** — сужает `153.61.0.0/16` до `153.61.208.0/20` + `153.61.224.0/22` | **3 активные `/48`** (`2607:6bc0::/48`, `2607:6bc0:11::/48`, `2607:6bc0:301::/48`) | Блокировка только активных подсетей |

---

## Быстрый старт

Замените `strict` на `active-only` в путях ниже, если предпочитаете суженный профиль.

### 1. Cloudflare WAF *(Free, Pro, Business и Enterprise)*

- **Рекомендуется (включая тариф Free)**: Скопируйте [`rules/strict/cloudflare/waf-custom-rule-inline.txt`](../../rules/strict/cloudflare/waf-custom-rule-inline.txt) (~1 034 символа при лимите 4 096, без оператора `matches`, занимает 1 правило) в **Security → Security rules → Custom rules → Edit expression** с действием **Block**.
- **Общий список аккаунта**: Импортируйте CSV без заголовков [`rules/strict/cloudflare/anthropic_sources.csv`](../../rules/strict/cloudflare/anthropic_sources.csv) в список `anthropic_sources` и используйте [`rules/strict/cloudflare/waf-custom-rule-list.txt`](../../rules/strict/cloudflare/waf-custom-rule-list.txt).
- **Enterprise Bot Management**: Используйте [`rules/strict/cloudflare/waf-custom-rule-enterprise.txt`](../../rules/strict/cloudflare/waf-custom-rule-enterprise.txt).
- **Не используйте** устаревшие *IP Access Rules* (они отклоняют `/21`, `/22` и `/32`).

### 2. Caddy, Nginx, nftables, UFW, iptables и `robots.txt`

```bash
# Caddy (укажите `order abort before handle` в глобальном блоке — см. rules/strict/caddy/Caddyfile.example)
sudo install -d /etc/caddy/snippets
sudo cp rules/strict/caddy/block_anthropic.caddy /etc/caddy/snippets/block_anthropic.caddy
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy

# Nginx (добавьте `include /etc/nginx/snippets/block-anthropic.conf;` в каждый блок server {})
sudo cp rules/strict/nginx/00-anthropic-block-maps.conf /etc/nginx/conf.d/
sudo install -d /etc/nginx/snippets && sudo cp rules/strict/nginx/block-anthropic.conf /etc/nginx/snippets/
sudo nginx -t && sudo systemctl reload nginx

# nftables (рекомендуется: хост + Docker/Podman)
sudo install -d /etc/nftables.d && sudo cp rules/strict/nftables/anthropic.nft /etc/nftables.d/anthropic.nft
sudo nft --check --file /etc/nftables.d/anthropic.nft && sudo nft --file /etc/nftables.d/anthropic.nft

# UFW и iptables/ipset
sudo bash rules/strict/ufw/block-anthropic-ufw.sh apply
sudo bash rules/strict/iptables/block-anthropic-iptables.sh apply
```

Разместите [`rules/robots/robots.txt`](../../rules/robots/robots.txt) по пути `/robots.txt` на основном домене и каждом поддомене (все именованные токены + `__usage_ai-training`).

---

## Проверка после развёртывания

```bash
curl -i -A "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/153.0.0.0 Safari/537.36" https://your-domain.example/
curl -i -A "Claude-User (claude-code/2.1.84; +https://support.anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.40609.0 Chrome/148.0.7778.280 Safari/537.36" https://your-domain.example/
```

---

## Важные замечания, участие и лицензия

- Если серверу требуются исходящие запросы к `api.anthropic.com`, раскомментируйте `# ct state established,related accept` в `anthropic.nft` или используйте только L7-фильтрацию.
- Известные ограничения протокола: расширение **Claude in Chrome** (обычный IP и UA пользователя) и выдача индекса **Brave Search**.
- **Участие и сопровождение**: см. [`CONTRIBUTING.md`](../../CONTRIBUTING.md) и [`AGENTS.md`](../../AGENTS.md).
- **Лицензия**: **MIT + NO CLAUDE License (`LicenseRef-MITNC-1.0`)** — см. [`LICENSE`](../../LICENSE) (на основе [the-shop/mitnc](https://github.com/the-shop/mitnc)).
