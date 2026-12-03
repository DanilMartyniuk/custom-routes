#!/usr/bin/env python3
"""Operator-side helper: merge the generated relay routing into a server config.

    compose_xray_relay.py --base server.json --relay My_Bypass_Russia_XrayRelay.json \\
                          [--local relay_local.json] --out final.json

Xray's own multi-file merge REPLACES `routing.rules` (the last file wins), so the
generated rules cannot simply be passed as a second -config. This helper performs
the explicit merge instead. It deploys nothing and holds no secrets.

Resulting rule order:
  1. rules already in the base config (deployment infrastructure / DNS routing)
  2. generated security tier (non-public block, relay block overrides)
  3. local exclusions from --local (deployment-specific, kept out of the public repo)
  4. generated force-foreign, direct overrides, custom, upstream rules
  5. generated TCP/UDP catch-all to the `foreign` balancer

--local file format (native Xray condition values, always blocked):
    {"block": [{"ip": ["198.51.100.7/32"], "port": "22"}, {"domain": ["full:mgmt.example.net"]}]}
"""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import sys

import build_xray_relay as relay_mod
from build_xray_relay import BALANCER, BLOCK, DIRECT, INBOUND_TAG, RelayError, SECURITY_TAG_PREFIX

LOCAL_COND_KEYS = ("domain", "ip", "port", "network")


def _local_rules(local) -> list[dict]:
    if local is None:
        return []
    if not isinstance(local, dict) or set(local) != {"block"} or not isinstance(local["block"], list):
        raise RelayError("local exclusions must be {\"block\": [ ... ]}")
    rules = []
    for i, item in enumerate(local["block"], 1):
        if not isinstance(item, dict) or not item or set(item) - set(LOCAL_COND_KEYS):
            raise RelayError(f"local exclusion #{i}: allowed keys are {LOCAL_COND_KEYS}")
        rule: dict = {"inboundTag": [INBOUND_TAG]}
        for key in LOCAL_COND_KEYS:
            if key not in item:
                continue
            val = item[key]
            if key in ("domain", "ip"):
                if not isinstance(val, list) or not val or not all(isinstance(v, str) and v for v in val):
                    raise RelayError(f"local exclusion #{i}: {key} must be a non-empty list of strings")
                if key == "ip":
                    for v in val:
                        try:
                            ipaddress.ip_network(v, strict=False)
                        except ValueError as exc:
                            raise RelayError(f"local exclusion #{i}: invalid ip {v!r}: {exc}") from exc
            elif not isinstance(val, str) or not val:
                raise RelayError(f"local exclusion #{i}: {key} must be a non-empty string")
            rule[key] = val
        rule["outboundTag"] = BLOCK
        rule["ruleTag"] = f"local-excl-{i}"
        rules.append(rule)
    return rules


def _check_base(base: dict) -> None:
    if not isinstance(base, dict):
        raise RelayError("base config must be a JSON object")
    inbounds = {i.get("tag"): i for i in base.get("inbounds", []) if isinstance(i, dict)}
    if INBOUND_TAG not in inbounds:
        raise RelayError(f"base config must define an inbound tagged {INBOUND_TAG!r}")
    outbounds = {o.get("tag"): o for o in base.get("outbounds", []) if isinstance(o, dict)}
    if outbounds.get(DIRECT, {}).get("protocol") != "freedom":
        raise RelayError(f"base config must define outbound {DIRECT!r} (freedom)")
    if outbounds.get(BLOCK, {}).get("protocol") != "blackhole":
        raise RelayError(f"base config must define outbound {BLOCK!r} (blackhole)")
    balancers = {b.get("tag"): b for b in base.get("routing", {}).get("balancers", []) if isinstance(b, dict)}
    bal = balancers.get(BALANCER)
    if bal is None:
        raise RelayError(f"base config must define a balancer tagged {BALANCER!r}")
    fallback = bal.get("fallbackTag")
    if not fallback or outbounds.get(fallback, {}).get("protocol") != "blackhole":
        raise RelayError(f"balancer {BALANCER!r} must set fallbackTag to a blackhole outbound so traffic is dropped, "
                         "never sent direct, when every exit is unavailable")
    if "observatory" not in base and "burstObservatory" not in base:
        raise RelayError("base config must define observatory or burstObservatory covering the exits: "
                         "Xray refuses to start a balancer with fallbackTag without one, and fallback only triggers on observed failures")
    for i, r in enumerate(base.get("routing", {}).get("rules", [])):
        if isinstance(r, dict) and not (set(r) - {"outboundTag", "balancerTag", "ruleTag", "type"}):
            raise RelayError(f"base routing rule {i} is an unconditional catch-all and would shadow every relay rule")


def compose(base: dict, relay_doc: dict, local=None) -> dict:
    relay_mod.validate_output(relay_doc)
    _check_base(base)
    out = copy.deepcopy(base)
    routing = out.setdefault("routing", {})
    base_rules = routing.get("rules", [])
    if not isinstance(base_rules, list):
        raise RelayError("base routing.rules must be a list")
    for r in base_rules:
        if isinstance(r, dict) and str(r.get("ruleTag", "")).startswith(("relay-", "local-excl-")):
            raise RelayError("base routing already contains relay-generated rules; compose from the pristine base config")

    gen = relay_doc["routing"]["rules"]
    split = max(i for i, r in enumerate(gen) if r["ruleTag"].startswith(SECURITY_TAG_PREFIX)) + 1
    merged = list(base_rules) + gen[:split] + _local_rules(local) + gen[split:]

    old = routing.get("domainStrategy")
    new = relay_doc["routing"]["domainStrategy"]
    if old not in (None, new):
        print(f"warning: base domainStrategy {old!r} replaced by {new!r}", file=sys.stderr)
    routing["domainStrategy"] = new
    routing["rules"] = merged
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--base", required=True)
    ap.add_argument("--relay", default=relay_mod.OUT_DEFAULT)
    ap.add_argument("--local")
    ap.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    try:
        with open(args.base, encoding="utf-8") as fh:
            base = json.load(fh)
        with open(args.relay, encoding="utf-8") as fh:
            gen = json.load(fh)
        local = None
        if args.local:
            with open(args.local, encoding="utf-8") as fh:
                local = json.load(fh)
        final = compose(base, gen, local)
        relay_mod.atomic_write(args.out, relay_mod.dumps(final))
    except (RelayError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"OK: wrote {args.out} ({len(final['routing']['rules'])} routing rules)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
