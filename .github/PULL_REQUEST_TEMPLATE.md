## Summary

<!-- Describe what this PR changes and why -->

## Change Type

- [ ] IP / CIDR / ASN data update (`data/sources.json`)
- [ ] User-Agent / Bot ID / Referer rule update
- [ ] Generator or upstream sync script change (`scripts/`)
- [ ] New platform support
- [ ] CI/CD or validation enhancement
- [ ] Documentation / i18n translation update

## Authoritative Provenance (Required for IP/ASN/UA Changes)

<!-- Link ARIN RDAP AP-2440, RIPEstat BGP (min_peers_seeing >= 10), bots.json, .well-known/sail, or observed User-Agent logs -->

## Verification Checklist

- [ ] Ran `python scripts/generate.py` and committed updated `lists/` and `rules/`
- [ ] Ran `python scripts/generate.py --check` (zero drift)
- [ ] Ran `python scripts/validate.py`
- [ ] Ran `python -m unittest discover -s tests -v`
- [ ] Confirmed no retired GCP IPs or non-Anthropic false positives (e.g., `Haiku-SearchBot`) were added
- [ ] Confirmed all contributions are licensed under `LicenseRef-MITNC-1.0`
