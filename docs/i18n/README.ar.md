<div align="center" dir="rtl">

# fuxkANT

**قواعد شاملة وقابلة للتحديث التلقائي لجدران الحماية (L3/L4 و L7) والوكلاء العكسيين و WAF و `robots.txt` لحظر البنية التحتية لشركة Anthropic (`AP-2440`) وزواحفها ومتصفحات الوكلاء السحابية وأدوات سطر الأوامر ومتصفحات سطح المكتب المدمجة.**

[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](../../LICENSE)
[![CI](https://github.com/DejavuMoe/fuxkANT/actions/workflows/ci.yml/badge.svg)](../../.github/workflows/ci.yml)

[English](../../README.md) | [简体中文](./README.zh-CN.md) | [繁體中文](./README.zh-TW.md) | [日本語](./README.ja.md) | [한국어](./README.ko.md) | [Español](./README.es.md) | [Français](./README.fr.md) | [Deutsch](./README.de.md) | [Português](./README.pt-BR.md) | [Русский](./README.ru.md) | **العربية** | [हिन्दी](./README.hi.md)

</div>

---

<div dir="rtl">

## لماذا `fuxkANT`؟

حظر `AS399358` أو `ClaudeBot` وحده يترك معظم حركة مرور Anthropic تمر دون عائق:

1. **5 أرقام ASN وليس رقماً واحداً**: تحت معرّف المؤسسة `AP-2440` في ARIN تمتلك Anthropic خمسة أرقام ASN (`AS399358`، `AS60808`، `AS4167`، `AS400243`، `AS401551`). يعلن `AS60808` بنشاط عن الشبكة `209.249.57.0/24` (المفقودة غالباً في القوائم المجتمعية)، كما يتم حظر الأرقام الاحتياطية الثلاثة مسبقاً على حافة WAF.
2. **90.9% من عناوين IP النشطة تعمل خارج ASN الخاص بها**: تعلن أرقام ASN الخاصة عن 768 عنوان IPv4 فقط، بينما تُعلن **7,702 عنوان IPv4 نشط** عبر **AWS (`AS16509`)** و **Google Cloud (`AS396982`)**، بما يشمل `claude.com/crawling/bots.json` ومصدر المتصفح السحابي `claude.com/.well-known/sail`.
3. **العملاء المحليون يستخدمون عناوين IP للمستخدمين**: يصدر **Claude Code (`WebFetch`)** ومتصفح **Claude Desktop / Cowork** المدمج من شبكات المستخدمين، مما يستلزم الحظر على الطبقة السابعة (L7) عبر User-Agent.
4. **حماية متعددة الطبقات وسد ثغرة Docker**:
   - يوقف حظر User-Agent على الطبقة L7 أيضاً الماسحات الضارة التي تنتحل `ClaudeBot` لفحص `/.env` و `/.git` و `/.claude/settings.json`.
   - تغطي قواعد `nftables` و `ufw` و `iptables`/`ipset` سلاسل **`FORWARD` / `ufw route` / `DOCKER-USER`** لمنع حاويات Docker/Podman من تجاوز سلسلة `INPUT`.
   - تم استبعاد عناوين GCP `/32` المتقاعدة والإيجابيات الكاذبة مثل `Haiku-SearchBot` (التابع لشركة Clerk SAS غير المرتبطة بـ Anthropic).

---

## ملفا البناء المتاحان

تُنشأ جميع القواعد والقوائم بشكل حتمي من [`data/sources.json`](../../data/sources.json) عبر [`scripts/generate.py`](../../scripts/generate.py):

| الملف الشخصي | المسار | تغطية IPv4 | تغطية IPv6 | الأنسب لـ |
| :--- | :--- | :--- | :--- | :--- |
| **`strict`** *(موصى به)* | [`rules/strict/`](../../rules/strict/) / [`lists/strict/`](../../lists/strict/) | **26 نطاق CIDR (68,886 عنوان IP)** — الشبكات الفائقة الكاملة لـ ARIN (`153.61.0.0/16`، `160.79.104.0/21`) + `209.249.57.0/24` + `216.73.216.0/22` + 22 عنوان GCP `/32` | **شبكة فائقة واحدة (`2607:6bc0::/32`)** | حظر شامل دون نقاط عمياء |
| **`active-only`** | [`rules/active-only/`](../../rules/active-only/) / [`lists/active-only/`](../../lists/active-only/) | **27 نطاق CIDR (8,470 عنوان IP)** — يضيق `153.61.0.0/16` إلى `153.61.208.0/20` + `153.61.224.0/22` | **3 شبكات `/48` نشطة** (`2607:6bc0::/48`، `2607:6bc0:11::/48`، `2607:6bc0:301::/48`) | حظر الشبكات الفرعية النشطة فقط |

---

## البدء السريع

استبدل `strict` بـ `active-only` في أي مسار أدناه إذا كنت تفضل الملف الأضيق.

### 1. Cloudflare WAF *(يدعم الخطط Free و Pro و Business و Enterprise)*

- **موصى به (متوافق مع الخطة المجانية Free)**: انسخ [`rules/strict/cloudflare/waf-custom-rule-inline.txt`](../../rules/strict/cloudflare/waf-custom-rule-inline.txt) (~1,034 حرفاً، أقل بكثير من حد 4,096 حرفاً، بدون عامل `matches`، يستهلك قاعدة واحدة فقط) والصقه في **Security → Security rules → Custom rules → Edit expression** مع اختيار الإجراء **Block**.
- **قائمة حساب مشتركة**: استورد ملف CSV بدون رؤوس [`rules/strict/cloudflare/anthropic_sources.csv`](../../rules/strict/cloudflare/anthropic_sources.csv) باسم `anthropic_sources` ثم استخدم [`rules/strict/cloudflare/waf-custom-rule-list.txt`](../../rules/strict/cloudflare/waf-custom-rule-list.txt).
- **Enterprise Bot Management**: استخدم [`rules/strict/cloudflare/waf-custom-rule-enterprise.txt`](../../rules/strict/cloudflare/waf-custom-rule-enterprise.txt).
- **لا تستخدم** قواعد *IP Access Rules* القديمة لأنها ترفض الأقنعة `/21` و `/22` و `/32`.

### 2. Caddy و Nginx و nftables و UFW و iptables و `robots.txt`

</div>

```bash
# Caddy (أضف `order abort before handle` في الكتلة العامة — راجع rules/strict/caddy/Caddyfile.example)
sudo install -d /etc/caddy/snippets
sudo cp rules/strict/caddy/block_anthropic.caddy /etc/caddy/snippets/block_anthropic.caddy
sudo caddy validate --config /etc/caddy/Caddyfile && sudo systemctl reload caddy

# Nginx (أضف `include /etc/nginx/snippets/block-anthropic.conf;` داخل كل كتلة server {})
sudo cp rules/strict/nginx/00-anthropic-block-maps.conf /etc/nginx/conf.d/
sudo install -d /etc/nginx/snippets && sudo cp rules/strict/nginx/block-anthropic.conf /etc/nginx/snippets/
sudo nginx -t && sudo systemctl reload nginx

# nftables (موصى به: المضيف + Docker/Podman)
sudo install -d /etc/nftables.d && sudo cp rules/strict/nftables/anthropic.nft /etc/nftables.d/anthropic.nft
sudo nft --check --file /etc/nftables.d/anthropic.nft && sudo nft --file /etc/nftables.d/anthropic.nft

# UFW و iptables/ipset
sudo bash rules/strict/ufw/block-anthropic-ufw.sh apply
sudo bash rules/strict/iptables/block-anthropic-iptables.sh apply
```

<div dir="rtl">

انشر [`rules/robots/robots.txt`](../../rules/robots/robots.txt) في `/robots.txt` على النطاق الرئيسي وكل نطاق فرعي (يتضمن جميع المعرّفات المسماة بالإضافة إلى `__usage_ai-training`).

---

## التحقق بعد النشر

</div>

```bash
curl -i -A "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; ClaudeBot/1.0; +claudebot@anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko; compatible; Claude-Agent/1.0) Chrome/153.0.0.0 Safari/537.36" https://your-domain.example/
curl -i -A "Claude-User (claude-code/2.1.84; +https://support.anthropic.com)" https://your-domain.example/
curl -i -A "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Claude/1.40609.0 Chrome/148.0.7778.280 Safari/537.36" https://your-domain.example/
```

<div dir="rtl">

---

## ملاحظات تشغيلية والمساهمة والترخيص

- إذا كان خادمك يحتاج إلى استدعاء `api.anthropic.com` خارجياً، قم بإلغاء التعليق عن `# ct state established,related accept` في `anthropic.nft` أو اكتفِ بالتصفية على الطبقة L7.
- النقاط العمياء المعروفة على مستوى البروتوكول: إضافة **Claude in Chrome** (تستخدم عنوان IP ومتصفح المستخدم الفعلي) ومقتطفات البحث المفهرسة عبر **Brave Search**.
- **المساهمة والصيانة**: راجع [`CONTRIBUTING.md`](../../CONTRIBUTING.md) و [`AGENTS.md`](../../AGENTS.md).
- **الترخيص**: مرخّص بموجب **MIT + NO CLAUDE License (`LicenseRef-MITNC-1.0`)** — راجع [`LICENSE`](../../LICENSE) (مبني على [the-shop/mitnc](https://github.com/the-shop/mitnc)).

</div>
