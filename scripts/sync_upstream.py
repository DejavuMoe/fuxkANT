#!/usr/bin/env python3
"""Sync Anthropic network assets from authoritative unauthenticated upstream sources.

Upstreams queried:
  1. ARIN RDAP entity AP-2440 (ASNs + directly registered IPv4/IPv6 supernets)
  2. RIPEstat announced-prefixes / ris-prefixes for all AP-2440 ASNs (route-leak filtered)
  3. https://claude.com/crawling/bots.json (official crawler prefixes)
  4. https://claude.com/.well-known/sail (TOML cloud-hosted browser prefixes)

All discovered prefixes pass strict safety circuit breakers (min prefix length, bogon/private
rejection, Cloudflare infrastructure exclusion, and retired GCP IP exclusion) before any file
is modified.
"""

from __future__ import annotations

import argparse
import datetime as dt
import ipaddress
import json
import sys
import tomllib
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from common import (
    DATA_PATH,
    IPNetwork,
    SafetyViolation,
    load_sources,
    normalize_lf,
    parse_network,
    validate_network_safety,
)
import generate as generator

USER_AGENT = "fuxkANT-upstream-sync/1.0 (+https://github.com/DejavuMoe/fuxkANT)"


def fetch_text(url: str, *, timeout: int = 20) -> str:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json, application/rdap+json, text/plain, */*",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8")


def parse_arin_rdap(payload: dict[str, Any]) -> tuple[list[int], list[IPNetwork]]:
    """Extract ASNs and owned CIDR supernets from an ARIN RDAP entity payload."""
    asns: set[int] = set()
    for autnum in payload.get("autnums", []):
        start = autnum.get("startAutnum")
        end = autnum.get("endAutnum", start)
        if start is None:
            continue
        start_i, end_i = int(start), int(end)
        if end_i - start_i > 64:
            raise SafetyViolation(f"Suspicious ARIN autnum range: {start_i}-{end_i}")
        for num in range(start_i, end_i + 1):
            asns.add(num)

    nets: list[IPNetwork] = []
    for net_obj in payload.get("networks", []):
        cidrs = net_obj.get("cidr0_cidrs", [])
        if cidrs:
            for item in cidrs:
                if "v4prefix" in item and "length" in item:
                    nets.append(parse_network(f"{item['v4prefix']}/{item['length']}"))
                elif "v6prefix" in item and "length" in item:
                    nets.append(parse_network(f"{item['v6prefix']}/{item['length']}"))
        elif net_obj.get("startAddress") and net_obj.get("endAddress"):
            start_ip = ipaddress.ip_address(net_obj["startAddress"])
            end_ip = ipaddress.ip_address(net_obj["endAddress"])
            nets.extend(ipaddress.summarize_address_range(start_ip, end_ip))

    return sorted(asns), nets


def parse_ripestat_prefixes(
    payload: dict[str, Any],
    *,
    min_peers_seeing: int = 10,
) -> list[IPNetwork]:
    """Extract actively announced BGP prefixes from RIPEstat JSON."""
    data = payload.get("data", {})
    nets: list[IPNetwork] = []

    # Supports both ris-prefixes (with originating/transiting) and announced-prefixes formats.
    if "prefixes" in data and isinstance(data["prefixes"], list):
        for item in data["prefixes"]:
            raw_prefix = item.get("prefix") if isinstance(item, dict) else item
            if not raw_prefix:
                continue
            peers = item.get("peers_seeing") if isinstance(item, dict) else None
            if peers is not None and int(peers) < min_peers_seeing:
                continue
            nets.append(parse_network(str(raw_prefix)))
    elif "prefixes" in data and isinstance(data["prefixes"], dict):
        for family_key in ("v4", "v6"):
            fam = data["prefixes"].get(family_key, {})
            for raw_prefix in fam.get("originating", []):
                nets.append(parse_network(str(raw_prefix)))

    return nets


def parse_bots_json(payload: dict[str, Any]) -> tuple[str | None, list[IPNetwork]]:
    """Extract crawler prefixes and creationTime from claude.com/crawling/bots.json."""
    creation_time = payload.get("creationTime")
    nets: list[IPNetwork] = []
    for item in payload.get("prefixes", []):
        if "ipv4Prefix" in item:
            nets.append(parse_network(item["ipv4Prefix"], allow_bare_ip=True))
        if "ipv6Prefix" in item:
            nets.append(parse_network(item["ipv6Prefix"], allow_bare_ip=True))
    return creation_time, nets


def parse_sail_toml(raw_toml: str) -> tuple[str | None, list[IPNetwork]]:
    """Extract agentic browser prefixes from claude.com/.well-known/sail TOML."""
    parsed = tomllib.loads(raw_toml)
    updated = parsed.get("updated_at") or parsed.get("last_updated") or parsed.get("created_at")
    if isinstance(updated, (dt.datetime, dt.date)):
        updated = updated.isoformat()
    nets: list[IPNetwork] = []

    def collect(obj: Any) -> None:
        if isinstance(obj, dict):
            for key, val in obj.items():
                if key in ("ipv4_prefixes", "ipv6_prefixes", "ipv4", "ipv6") and isinstance(val, list):
                    for raw_ip in val:
                        nets.append(parse_network(str(raw_ip), allow_bare_ip=True))
                else:
                    collect(val)
        elif isinstance(obj, list):
            for elem in obj:
                collect(elem)

    collect(parsed)
    return (str(updated) if updated else None), nets


def _covered_by_any(net: IPNetwork, parents: list[IPNetwork]) -> bool:
    return any(net.version == p.version and net.subnet_of(p) for p in parents)


def merge_upstream_data(
    existing: dict[str, Any],
    *,
    arin_asns: list[int],
    arin_nets: list[IPNetwork],
    bgp_by_asn: dict[int, list[IPNetwork]],
    bots_snapshot: str | None,
    bots_nets: list[IPNetwork],
    sail_snapshot: str | None,
    sail_nets: list[IPNetwork],
) -> dict[str, Any]:
    """Merge validated upstream assets into a new sources.json document."""
    safety = existing["safety"]
    retired = {parse_network(r) for r in safety.get("retired_ips", [])}

    def filter_and_validate(nets: list[IPNetwork]) -> list[IPNetwork]:
        kept: list[IPNetwork] = []
        for net in nets:
            if any(net.version == r.version and net == r for r in retired):
                continue
            validate_network_safety(net, safety, reject_retired=True)
            kept.append(net)
        v4 = list(ipaddress.collapse_addresses([n for n in kept if n.version == 4]))
        v6 = list(ipaddress.collapse_addresses([n for n in kept if n.version == 6]))
        return v4 + v6

    arin_clean = filter_and_validate(arin_nets)
    bots_clean = filter_and_validate(bots_nets)
    sail_clean = filter_and_validate(sail_nets)
    bgp_clean_by_asn = {asn: filter_and_validate(nets) for asn, nets in bgp_by_asn.items()}

    if not arin_clean or not bots_clean:
        raise SafetyViolation("Refusing to merge empty ARIN or bots.json upstream result.")

    updated = json.loads(json.dumps(existing))
    now_utc = dt.datetime.now(dt.timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    updated["metadata"]["last_verified_utc"] = now_utc
    if bots_snapshot:
        updated["metadata"]["snapshots"]["bots_json"] = bots_snapshot
    if sail_snapshot:
        updated["metadata"]["snapshots"]["sail"] = sail_snapshot

    # Merge ASNs while preserving existing metadata/notes.
    existing_asns = {int(a["asn"]): a for a in updated["asns"]}
    for asn in arin_asns:
        announced = bool(bgp_clean_by_asn.get(asn))
        if asn in existing_asns:
            existing_asns[asn]["announced"] = announced
            existing_asns[asn]["status"] = "active" if announced else "reserved"
        else:
            existing_asns[asn] = {
                "asn": asn,
                "as_name": f"AP-2440-{asn}",
                "status": "active" if announced else "reserved",
                "announced": announced,
                "assigned_date": now_utc[:10],
                "notes": "Discovered via ARIN RDAP AP-2440 sync.",
            }
    updated["asns"] = [existing_asns[k] for k in sorted(existing_asns)]

    # Preserve existing active-only documentation subnets (such as 153.61.208.0/20, 153.61.224.0/22, and AWS BYOIP IPv6 /48s).
    preserved_active_only = [
        p
        for p in existing["prefixes"]
        if p.get("profiles") == ["active-only"]
    ]
    existing_meta = {p["cidr"]: p for p in existing["prefixes"]}

    new_prefixes: list[dict[str, Any]] = []
    seen_strict: list[IPNetwork] = []

    def add_prefix(
        net: IPNetwork,
        *,
        category: str,
        profiles: list[str],
        origin_asn: str,
        source: str,
        comment: str,
    ) -> None:
        cidr = net.with_prefixlen
        prev = existing_meta.get(cidr)
        new_prefixes.append(
            {
                "cidr": cidr,
                "family": "ipv4" if net.version == 4 else "ipv6",
                "category": prev["category"] if prev else category,
                "profiles": profiles,
                "origin_asn": prev["origin_asn"] if prev else origin_asn,
                "source": prev["source"] if prev else source,
                "comment": prev["comment"] if prev else comment,
            }
        )
        if "strict" in profiles:
            seen_strict.append(net)

    # 1. ARIN supernets
    active_only_nets = [parse_network(p["cidr"]) for p in preserved_active_only]
    for net in arin_clean:
        has_narrower_active = any(
            a.version == net.version and a.subnet_of(net) and a != net
            for a in active_only_nets
        )
        profiles = ["strict"] if has_narrower_active else ["strict", "active-only"]
        add_prefix(
            net,
            category="arin_supernet",
            profiles=profiles,
            origin_asn="ARIN AP-2440",
            source="arin_rdap",
            comment="Anthropic ARIN AP-2440 Supernet",
        )

    # Re-add narrower active-only subnets
    for entry in preserved_active_only:
        net = parse_network(entry["cidr"])
        validate_network_safety(net, safety, reject_retired=True)
        new_prefixes.append(entry)

    # 2. BGP prefixes announced by AP-2440 ASNs outside ARIN supernets (e.g. AS60808 -> 209.249.57.0/24)
    for asn, nets in sorted(bgp_clean_by_asn.items()):
        for net in nets:
            if _covered_by_any(net, seen_strict):
                continue
            add_prefix(
                net,
                category="own_asn_prefix",
                profiles=["strict", "active-only"],
                origin_asn=f"AS{asn} (Anthropic)",
                source="ripestat_bgp",
                comment=f"Anthropic AS{asn} BGP Prefix",
            )

    # 3. Official bots.json prefixes not covered by ARIN supernets
    for net in bots_clean:
        if _covered_by_any(net, seen_strict):
            continue
        is_cluster = isinstance(net, ipaddress.IPv4Network) and net.prefixlen < 32
        add_prefix(
            net,
            category="aws_crawler_cluster" if is_cluster else "gcp_crawler_bots_json",
            profiles=["strict", "active-only"],
            origin_asn="AS16509 (AWS)" if is_cluster else "AS396982 (GCP)",
            source="bots_json",
            comment="Anthropic AWS Crawler Cluster" if is_cluster else "Anthropic Crawler bots.json (GCP)",
        )

    # 4. Official SAIL prefixes not already covered
    for net in sail_clean:
        if _covered_by_any(net, seen_strict):
            continue
        add_prefix(
            net,
            category="gcp_sail_browser",
            profiles=["strict", "active-only"],
            origin_asn="AS396982 (GCP)",
            source="sail",
            comment="Anthropic SAIL Claude-Agent (GCP)",
        )

    updated["prefixes"] = new_prefixes
    return updated


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Sync Anthropic network assets from upstream feeds.")
    parser.add_argument("--sources", type=Path, default=DATA_PATH, help="Path to data/sources.json")
    parser.add_argument("--dry-run", action="store_true", help="Fetch and validate without modifying files")
    parser.add_argument("--generate", action="store_true", help="Regenerate rules and lists after updating")
    parser.add_argument("--timeout", type=int, default=20, help="HTTP request timeout in seconds")
    args = parser.parse_args(argv)

    existing = load_sources(args.sources)
    upstreams = existing["upstreams"]

    try:
        arin_payload = json.loads(fetch_text(upstreams["arin_rdap"]["url"], timeout=args.timeout))
        arin_asns, arin_nets = parse_arin_rdap(arin_payload)

        all_asns = sorted(set(arin_asns) | {int(a["asn"]) for a in existing["asns"]})
        min_peers = int(upstreams["ripestat_announced_prefixes"].get("min_peers_seeing", 10))
        bgp_by_asn: dict[int, list[IPNetwork]] = {}
        for asn in all_asns:
            url = upstreams["ripestat_announced_prefixes"]["url_template"].format(asn=asn)
            bgp_payload = json.loads(fetch_text(url, timeout=args.timeout))
            bgp_by_asn[asn] = parse_ripestat_prefixes(bgp_payload, min_peers_seeing=min_peers)

        bots_payload = json.loads(fetch_text(upstreams["bots_json"]["url"], timeout=args.timeout))
        bots_snapshot, bots_nets = parse_bots_json(bots_payload)

        sail_raw = fetch_text(upstreams["sail"]["url"], timeout=args.timeout)
        sail_snapshot, sail_nets = parse_sail_toml(sail_raw)
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
        print(f"ERROR: Upstream fetch/parse failed: {exc}", file=sys.stderr)
        return 1

    merged = merge_upstream_data(
        existing,
        arin_asns=arin_asns,
        arin_nets=arin_nets,
        bgp_by_asn=bgp_by_asn,
        bots_snapshot=bots_snapshot,
        bots_nets=bots_nets,
        sail_snapshot=sail_snapshot,
        sail_nets=sail_nets,
    )

    # Validate both profiles end-to-end before writing anything.
    generator.build_all_outputs(merged)

    if args.dry_run:
        print("[+] Dry-run succeeded: all upstream prefixes passed safety circuit breakers and profile checks.")
        return 0

    args.sources.write_bytes(normalize_lf(json.dumps(merged, indent=2)).encode("utf-8"))
    print(f"[+] Updated {args.sources}")

    if args.generate:
        return generator.main(["--sources", str(args.sources)])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
