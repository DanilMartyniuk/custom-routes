#!/usr/bin/env python3
"""Merge upstream Throne "Bypass_Russia" route profile with profiles/clients.json.

Output: generated/My_Bypass_Russia (same throne://route/<base64> format as upstream),
to be used as the Fetch URL in Throne.
"""
import base64
import json
import sys
import urllib.request
from pathlib import Path

from rule_sources import load_rules

UPSTREAM = "https://raw.githubusercontent.com/throneproj/routeprofiles/profile/Bypass_Russia"
PREFIX = "throne://route/"
OUT_NAME = "My Bypass Russia"


def decode(raw: str) -> dict:
    b64 = raw.strip().split(PREFIX)[-1]
    b64 += "=" * (-len(b64) % 4)
    try:
        data = base64.b64decode(b64, validate=True)
    except Exception:
        data = base64.urlsafe_b64decode(b64)
    return json.loads(data)


def encode(profile: dict) -> str:
    js = json.dumps(profile, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return PREFIX + base64.b64encode(js.encode()).decode().rstrip("=")


def main() -> int:
    raw = urllib.request.urlopen(UPSTREAM, timeout=30).read().decode()
    prof = decode(raw)
    if prof.get("kind") != "throne-route-profile" or not isinstance(prof.get("rules"), list):
        print("Unexpected upstream format, aborting", file=sys.stderr)
        return 1

    custom = load_rules("clients")
    for i, r in enumerate(custom, 1):
        r.setdefault("type", "custom")
        r.setdefault("action", "route")
        r.setdefault("name", f"custom rule #{i}")

    rules = prof["rules"]
    # Custom rules go before the first rule-set (geo) rule so they win over it.
    idx = next((i for i, r in enumerate(rules) if "rule_set" in r), len(rules))
    rules[idx:idx] = custom
    prof["name"] = OUT_NAME

    # ==========================================
    # NEW: Force Rule-Set Downloads to go Direct
    # ==========================================
    
    # 1. Define the new http_clients array
    if "http_clients" not in prof:
        prof["http_clients"] = []
    
    # Check if our direct client already exists to avoid duplicates
    has_direct_client = any(client.get("tag") == "direct-download" for client in prof["http_clients"])
    if not has_direct_client:
        prof["http_clients"].append({
            "tag": "direct-download",
            "outbound": "direct"
        })

    # 2. Update all remote rule-sets to use the new http_client
    # (Handling cases where rule_set is top-level or nested inside 'route')
    rule_sets = []
    if "rule_set" in prof:
        rule_sets = prof["rule_set"]
    elif "route" in prof and "rule_set" in prof["route"]:
        rule_sets = prof["route"]["rule_set"]

    for rs in rule_sets:
        if rs.get("type") == "remote":
            # Remove the deprecated field
            rs.pop("download_detour", None)
            # Assign the new direct download client
            rs["http_client"] = "direct-download"
            
    # ==========================================

    out = Path("generated/My_Bypass_Russia")
    out.parent.mkdir(exist_ok=True)
    out.write_text(encode(prof) + "\n", encoding="utf-8")
    print(f"OK: {len(custom)} custom rules inserted at position {idx + 1}, total {len(rules)}")
    print("OK: Rule-set downloads forced through 'direct' http_client.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
