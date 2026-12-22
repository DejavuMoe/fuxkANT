"""Shared dataset loading, CIDR normalization, and safety circuit breakers for fuxkANT."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_PATH = REPO_ROOT / "data" / "sources.json"

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

# Additional reserved / non-routable / special-purpose ranges that must never be blocked as Anthropic assets.
EXTRA_BOGON_V4 = (
    ipaddress.IPv4Network("0.0.0.0/8"),
    ipaddress.IPv4Network("10.0.0.0/8"),
    ipaddress.IPv4Network("100.64.0.0/10"),  # CGNAT (RFC 6598)
    ipaddress.IPv4Network("127.0.0.0/8"),
    ipaddress.IPv4Network("169.254.0.0/16"),
    ipaddress.IPv4Network("172.16.0.0/12"),
    ipaddress.IPv4Network("192.0.0.0/24"),
    ipaddress.IPv4Network("192.0.2.0/24"),
    ipaddress.IPv4Network("192.168.0.0/16"),
    ipaddress.IPv4Network("198.18.0.0/15"),
    ipaddress.IPv4Network("198.51.100.0/24"),
    ipaddress.IPv4Network("203.0.113.0/24"),
    ipaddress.IPv4Network("224.0.0.0/4"),
    ipaddress.IPv4Network("240.0.0.0/4"),
)

EXTRA_BOGON_V6 = (
    ipaddress.IPv6Network("::/128"),
    ipaddress.IPv6Network("::1/128"),
    ipaddress.IPv6Network("64:ff9b::/96"),
    ipaddress.IPv6Network("100::/64"),
    ipaddress.IPv6Network("2001:db8::/32"),
    ipaddress.IPv6Network("fc00::/7"),
    ipaddress.IPv6Network("fe80::/10"),
    ipaddress.IPv6Network("ff00::/8"),
)


class SafetyViolation(ValueError):
    """Raised when a prefix or rule violates safety circuit breakers."""


def load_sources(path: Path = DATA_PATH) -> dict[str, Any]:
    """Load the canonical dataset from data/sources.json."""
    with path.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def parse_network(raw: str, *, allow_bare_ip: bool = False) -> IPNetwork:
    """Parse an IPv4 or IPv6 CIDR (optionally normalizing bare IPs to /32 or /128)."""
    value = raw.strip()
    if not value:
        raise SafetyViolation("Empty CIDR value")
    if "/" not in value:
        if not allow_bare_ip:
            raise SafetyViolation(f"CIDR missing prefix length: {value!r}")
        addr = ipaddress.ip_address(value)
        suffix = "/32" if addr.version == 4 else "/128"
        value = f"{addr.compressed}{suffix}"
    try:
        return ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise SafetyViolation(f"Invalid or non-canonical CIDR {raw!r}: {exc}") from exc


def validate_network_safety(
    net: IPNetwork,
    safety_cfg: dict[str, Any],
    *,
    reject_retired: bool = True,
) -> None:
    """Enforce prefix-length, bogon, protected-CDN, and retired-IP circuit breakers."""
    min_v4 = int(safety_cfg.get("min_ipv4_prefix_len", 16))
    min_v6 = int(safety_cfg.get("min_ipv6_prefix_len", 32))

    if isinstance(net, ipaddress.IPv4Network):
        if net.prefixlen < min_v4:
            raise SafetyViolation(
                f"IPv4 prefix {net.with_prefixlen} is broader than minimum allowed /{min_v4}"
            )
        for bogon in EXTRA_BOGON_V4:
            if net.overlaps(bogon):
                raise SafetyViolation(
                    f"IPv4 prefix {net.with_prefixlen} overlaps reserved/bogon range {bogon}"
                )
    else:
        if net.prefixlen < min_v6:
            raise SafetyViolation(
                f"IPv6 prefix {net.with_prefixlen} is broader than minimum allowed /{min_v6}"
            )
        for bogon in EXTRA_BOGON_V6:
            if net.overlaps(bogon):
                raise SafetyViolation(
                    f"IPv6 prefix {net.with_prefixlen} overlaps reserved/bogon range {bogon}"
                )

    if (
        net.is_private
        or net.is_loopback
        or net.is_link_local
        or net.is_multicast
        or net.is_reserved
        or net.is_unspecified
    ):
        raise SafetyViolation(f"Prefix {net.with_prefixlen} is non-global/special-purpose")

    for protected_raw in safety_cfg.get("protected_cidrs", []):
        protected = parse_network(protected_raw)
        if protected.version == net.version and net.overlaps(protected):
            raise SafetyViolation(
                f"Prefix {net.with_prefixlen} overlaps protected infrastructure range {protected}"
            )

    if reject_retired:
        for retired_raw in safety_cfg.get("retired_ips", []):
            retired = parse_network(retired_raw)
            if retired.version == net.version and (net == retired or retired.subnet_of(net) and net.prefixlen == retired.prefixlen):
                raise SafetyViolation(
                    f"Prefix {net.with_prefixlen} matches retired GCP IP {retired}"
                )


def resolve_profile_entries(
    data: dict[str, Any],
    profile: str,
) -> tuple[list[dict[str, Any]], list[ipaddress.IPv4Network], list[ipaddress.IPv6Network]]:
    """Return validated entries and collapsed IPv4/IPv6 network lists for a profile."""
    safety_cfg = data.get("safety", {})
    entries: list[dict[str, Any]] = []
    v4_nets: list[ipaddress.IPv4Network] = []
    v6_nets: list[ipaddress.IPv6Network] = []

    for entry in data.get("prefixes", []):
        if profile not in entry.get("profiles", []):
            continue
        net = parse_network(entry["cidr"])
        validate_network_safety(net, safety_cfg, reject_retired=True)
        expected_family = "ipv4" if net.version == 4 else "ipv6"
        if entry.get("family") != expected_family:
            raise SafetyViolation(
                f"Entry {entry['cidr']} declares family={entry.get('family')!r}, expected {expected_family!r}"
            )
        normalized = dict(entry)
        normalized["cidr"] = net.with_prefixlen
        normalized["_net"] = net
        entries.append(normalized)
        if isinstance(net, ipaddress.IPv4Network):
            v4_nets.append(net)
        else:
            v6_nets.append(net)

    collapsed_v4 = sorted(ipaddress.collapse_addresses(v4_nets))
    collapsed_v6 = sorted(ipaddress.collapse_addresses(v6_nets))

    # Ensure there are no redundant/overlapping entries within the same profile.
    if len(collapsed_v4) != len(v4_nets):
        raise SafetyViolation(
            f"Profile {profile!r} contains overlapping or uncollapsed IPv4 prefixes "
            f"({len(v4_nets)} raw vs {len(collapsed_v4)} collapsed)"
        )
    if len(collapsed_v6) != len(v6_nets):
        raise SafetyViolation(
            f"Profile {profile!r} contains overlapping or uncollapsed IPv6 prefixes "
            f"({len(v6_nets)} raw vs {len(collapsed_v6)} collapsed)"
        )

    return entries, collapsed_v4, collapsed_v6


def normalize_lf(content: str) -> str:
    """Ensure Unix LF line endings and a single trailing newline."""
    return content.replace("\r\n", "\n").replace("\r", "\n").rstrip("\n") + "\n"
