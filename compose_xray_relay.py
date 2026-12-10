#!/usr/bin/env python3
"""Operator-side helper: merge the generated relay routing into a server config.

    compose_xray_relay.py compose       --base base.json --relay generated/My_Bypass_Russia_XrayRelay.json \\
                                        [--local relay_local.json] --out candidate.json [--protect LIVE]
    compose_xray_relay.py check-base    --base base.json
    compose_xray_relay.py extract-infra --config live.json --out base.json --confirm-drop-user-rules

`compose` writes a PROTECTED CANDIDATE (mode 0600, new file, never a symlink, never an alias of any
input or of a --protect path such as the live config). It never touches the live configuration; use
install_xray_relay.py (explicit, privileged, opt-in) to validate and activate a candidate.

Xray's own multi-file merge REPLACES `routing.rules` (the last file wins), so the generated rules
cannot simply be passed as a second -config. This helper performs the explicit merge instead.

Base config contract (checked, never silently "fixed"):
  * every routing rule kept from the base is INFRASTRUCTURE: it has an explicit, non-empty
    `inboundTag` list that does NOT contain `vpn-in` (DNS inbound, health probes, ...). Rules that
    can apply to vpn-in (unscoped, vpn-in-scoped, mixed lists, catch-alls, old bypass rules) would sit
    in front of the generated policy and shadow it, so they are rejected with the offending rule shown;
  * the `foreign` balancer's candidates, fallback and observation are verified (see check_foreign).

Resulting rule order:
  1. base infrastructure rules  2. generated security tier  3. local exclusions (--local)
  4. generated force-foreign / direct overrides / custom / upstream rules  5. TCP/UDP catch-all

--local file format (native Xray condition values, always blocked, scoped to vpn-in):
    {"block": [{"ip": ["198.51.100.7/32"], "port": "22"}, {"domain": ["full:mgmt.example.net"]}]}
"""
from __future__ import annotations

import argparse
import copy
import ipaddress
import json
import os
import sys
import tempfile

import build_xray_relay as relay_mod
from build_xray_relay import BALANCER, BLOCK, DIRECT, INBOUND_TAG, RelayError, SECURITY_TAG_PREFIX

LOCAL_COND_KEYS = ("domain", "ip", "port", "network")
# Outbound protocols that never carry traffic to a foreign exit: selecting one as a "foreign" candidate
# would send foreign-bound traffic out of Russia directly, or drop it.
NON_EXIT_PROTOCOLS = frozenset({"freedom", "blackhole", "dns", "loopback"})
# Strategies whose observation behaviour was checked in Xray's source (26.11.9): all of them read the
# single `Observatory` feature that either `observatory` or `burstObservatory` provides.
SUPPORTED_STRATEGIES = ("random", "roundRobin", "leastPing", "leastLoad")
RELAY_RULE_PREFIXES = ("relay-", "local-excl-")


# --------------------------------------------------------------------------- local exclusions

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


# --------------------------------------------------------------------------- base routing contract

def _label(index: int, rule) -> str:
    tag = rule.get("ruleTag") if isinstance(rule, dict) else None
    return f"routing.rules[{index}]" + (f" (ruleTag {tag!r})" if tag else "")


def _brief(rule) -> str:
    text = json.dumps(rule, sort_keys=True)
    return text if len(text) <= 240 else text[:237] + "..."


def base_rule_conflicts(rules) -> list:
    """Base rules that are NOT safely scoped infrastructure. Returns (index, rule, reason) triples."""
    out = []
    for i, r in enumerate(rules):
        if not isinstance(r, dict):
            out.append((i, r, "is not a JSON object"))
            continue
        if str(r.get("ruleTag", "")).startswith(RELAY_RULE_PREFIXES):
            out.append((i, r, "is a relay-generated rule (this base was composed before; start from an infrastructure-only base)"))
            continue
        tags = r.get("inboundTag")
        if not (isinstance(tags, list) and tags and all(isinstance(t, str) and t for t in tags)):
            out.append((i, r, "has no explicit non-empty inboundTag list, so it can match vpn-in client traffic and would shadow the generated policy"))
        elif INBOUND_TAG in tags:
            out.append((i, r, f"is scoped to {INBOUND_TAG!r}: it IS user routing (old bypass or catch-all) and would shadow the generated policy"))
    return out


def _conflict_error(conflicts) -> RelayError:
    lines = [f"  - {_label(i, r)} {why}\n      {_brief(r)}" for i, r, why in conflicts]
    return RelayError(
        "base routing contains rules that can apply to vpn-in traffic and would sit in front of the generated policy:\n"
        + "\n".join(lines)
        + f"\nPreserved infrastructure rules must carry an explicit inboundTag list that does not contain {INBOUND_TAG!r}. "
        "Review and remove the user-routing rules deliberately, or write an infrastructure-only base with:\n"
        "  compose_xray_relay.py extract-infra --config <live config> --out base.json --confirm-drop-user-rules")


def extract_infra_base(config: dict):
    """Copy of `config` without the rules that can apply to vpn-in. Explicit, reported, never implicit."""
    if not isinstance(config, dict):
        raise RelayError("config must be a JSON object")
    out = copy.deepcopy(config)
    rules = out.get("routing", {}).get("rules", [])
    if not isinstance(rules, list):
        raise RelayError("routing.rules must be a list")
    dropped = base_rule_conflicts(rules)
    drop = {i for i, _, _ in dropped}
    if "routing" in out:
        out["routing"]["rules"] = [r for i, r in enumerate(rules) if i not in drop]
    return out, dropped


# --------------------------------------------------------------------------- foreign balancer contract

def _prefix_select(tags, selectors) -> list:
    """Xray's selector semantics (outbound.Manager.Select): strings.HasPrefix over tagged outbounds."""
    return sorted(t for t in tags if any(t.startswith(s) for s in selectors))


def _selector_list(value, what: str) -> list:
    if not isinstance(value, list) or not value or not all(isinstance(s, str) and s for s in value):
        raise RelayError(f"{what} must be a non-empty list of non-empty strings "
                         "(an empty string is a prefix of every tag and would select every outbound, including direct and block)")
    return value


def check_foreign(base: dict) -> list:
    """Verify the foreign balancer against Xray's source semantics. Returns the exit tags.

    Checks: selector resolves (prefix match) to >= 1 eligible exit; no direct/block/blackhole/freedom
    outbound and not the fallback itself is selected; fallbackTag is an explicit blackhole; the strategy is
    one whose behaviour was verified; exactly one observation config is present and its subjectSelector
    covers EVERY exit (Xray treats a candidate the observatory does not know as alive, so an uncovered
    dead exit would keep receiving traffic instead of triggering the fallback).
    """
    routing = base.get("routing", {})
    by_tag: dict = {}
    for o in base.get("outbounds", []):
        if not isinstance(o, dict):
            continue
        tag = o.get("tag")
        if tag in by_tag:
            raise RelayError(f"duplicate outbound tag {tag!r}")
        if tag:
            by_tag[tag] = o
    if by_tag.get(DIRECT, {}).get("protocol") != "freedom":
        raise RelayError(f"base config must define outbound {DIRECT!r} (freedom)")
    if by_tag.get(BLOCK, {}).get("protocol") != "blackhole":
        raise RelayError(f"base config must define outbound {BLOCK!r} (blackhole)")

    bal = next((b for b in routing.get("balancers", []) if isinstance(b, dict) and b.get("tag") == BALANCER), None)
    if bal is None:
        raise RelayError(f"base config must define a balancer tagged {BALANCER!r}")
    selector = _selector_list(bal.get("selector"), f"balancer {BALANCER!r} selector")
    candidates = _prefix_select(by_tag, selector)
    if not candidates:
        raise RelayError(f"balancer {BALANCER!r} selector {selector} matches no outbound tag: "
                         "every foreign-bound connection would fall back to the blackhole")

    fallback = bal.get("fallbackTag")
    if not isinstance(fallback, str) or not fallback:
        raise RelayError(f"balancer {BALANCER!r} must set fallbackTag to a blackhole outbound so traffic is dropped, "
                         "never sent direct, when every exit is unavailable")
    if by_tag.get(fallback, {}).get("protocol") != "blackhole":
        raise RelayError(f"balancer {BALANCER!r} fallbackTag {fallback!r} must be an existing blackhole outbound")

    bad = [c for c in candidates if c in (DIRECT, BLOCK, fallback) or by_tag[c].get("protocol") in NON_EXIT_PROTOCOLS]
    if bad:
        raise RelayError(f"balancer {BALANCER!r} selector {selector} selects outbounds that are not foreign exits: "
                         f"{[(c, by_tag[c].get('protocol')) for c in bad]}; narrow the selector (prefix match) so only real exits match")

    strategy = bal.get("strategy", {})
    stype = strategy.get("type", "random") if isinstance(strategy, dict) else None
    if stype not in SUPPORTED_STRATEGIES:
        raise RelayError(f"balancer {BALANCER!r} strategy {stype!r} is not one of the verified strategies {SUPPORTED_STRATEGIES}")

    observers = [k for k in ("observatory", "burstObservatory") if k in base]
    if not observers:
        raise RelayError("base config must define observatory or burstObservatory: Xray refuses to start a balancer with fallbackTag "
                         "without one, and the fallback only triggers on observed failures")
    if len(observers) > 1:
        raise RelayError("base config defines both observatory and burstObservatory; both provide the same Xray feature, so which one "
                         "the balancer uses is ambiguous. Keep exactly one")
    obs = base[observers[0]]
    obs_selector = _selector_list(obs.get("subjectSelector") if isinstance(obs, dict) else None, f"{observers[0]}.subjectSelector")
    uncovered = [c for c in candidates if not any(c.startswith(s) for s in obs_selector)]
    if uncovered:
        raise RelayError(f"{observers[0]}.subjectSelector {obs_selector} does not cover foreign exits {uncovered} "
                         f"(exits: {candidates}); an unobserved exit counts as alive and would never fail over to the blackhole")
    return candidates


def check_base(base: dict) -> list:
    if not isinstance(base, dict):
        raise RelayError("base config must be a JSON object")
    inbounds = {i.get("tag") for i in base.get("inbounds", []) if isinstance(i, dict)}
    if INBOUND_TAG not in inbounds:
        raise RelayError(f"base config must define an inbound tagged {INBOUND_TAG!r}")
    rules = base.get("routing", {}).get("rules", [])
    if not isinstance(rules, list):
        raise RelayError("base routing.rules must be a list")
    conflicts = base_rule_conflicts(rules)
    if conflicts:
        raise _conflict_error(conflicts)
    return check_foreign(base)


def compose(base: dict, relay_doc: dict, local=None) -> dict:
    relay_mod.validate_output(relay_doc)
    check_base(base)
    out = copy.deepcopy(base)
    routing = out.setdefault("routing", {})
    base_rules = routing.get("rules", [])

    gen = relay_doc["routing"]["rules"]
    if any(rule.get("protocol") == ["bittorrent"] for rule in gen):
        for inbound in out.get("inbounds", []):
            if inbound.get("tag") == INBOUND_TAG:
                inbound.setdefault("sniffing", {}).update(enabled=True, metadataOnly=False)
    split = max(i for i, r in enumerate(gen) if r["ruleTag"].startswith(SECURITY_TAG_PREFIX)) + 1
    merged = list(base_rules) + gen[:split] + _local_rules(local) + gen[split:]

    old = routing.get("domainStrategy")
    new = relay_doc["routing"]["domainStrategy"]
    if old not in (None, new):
        print(f"warning: base domainStrategy {old!r} replaced by {new!r}", file=sys.stderr)
    routing["domainStrategy"] = new
    routing["rules"] = merged
    return out


# --------------------------------------------------------------------------- protected candidate output

def same_path(a: str, b: str) -> bool:
    """True if a and b are the same file by name, realpath (symlinks, including parent dirs) or inode (hard links)."""
    if os.path.realpath(a) == os.path.realpath(b):
        return True
    try:
        return os.path.samefile(a, b)
    except OSError:
        return False


def write_candidate(out: str, text: str, protect=(), replace_candidate: bool = False) -> None:
    """Write a private (0600) candidate file. Refuses anything that could clobber an input or the live file."""
    if os.path.islink(out):
        raise RelayError(f"refusing to write through a symlink: {out}")
    for p in protect:
        if p and same_path(out, p):
            raise RelayError(f"output {out} is the same file as protected path {p} (symlink/hard-link/alias checked); "
                             "composition only produces a candidate, it must never replace an input or the live config")
    if os.path.lexists(out):
        if not replace_candidate:
            raise RelayError(f"candidate {out} already exists; choose a new path or pass --replace-candidate")
        if not os.path.isfile(out):
            raise RelayError(f"{out} exists and is not a regular file")
    directory = os.path.dirname(os.path.abspath(out))
    os.makedirs(directory, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=".candidate-")  # mkstemp creates 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            os.fchmod(fh.fileno(), 0o600)
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, out)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _load(path: str):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compose", help="write a protected candidate config")
    c.add_argument("--base", required=True)
    c.add_argument("--relay", default=relay_mod.OUT_DEFAULT)
    c.add_argument("--local")
    c.add_argument("--out", required=True, help="new candidate file (mode 0600)")
    c.add_argument("--protect", action="append", default=[], help="path that must never be overwritten (e.g. the live config); repeatable")
    c.add_argument("--replace-candidate", action="store_true", help="allow replacing an existing candidate file")
    k = sub.add_parser("check-base", help="verify a base config without writing anything")
    k.add_argument("--base", required=True)
    e = sub.add_parser("extract-infra", help="write an infrastructure-only base from an existing config")
    e.add_argument("--config", required=True)
    e.add_argument("--out", required=True)
    e.add_argument("--confirm-drop-user-rules", action="store_true", help="required: acknowledge that the listed rules are removed")
    e.add_argument("--replace-candidate", action="store_true")
    args = ap.parse_args(argv)
    try:
        if args.cmd == "check-base":
            print(f"OK: base is valid; foreign exits: {check_base(_load(args.base))}")
            return 0
        if args.cmd == "extract-infra":
            base, dropped = extract_infra_base(_load(args.config))
            for i, r, why in dropped:
                print(f"would drop {_label(i, r)} {why}\n    {_brief(r)}", file=sys.stderr)
            if dropped and not args.confirm_drop_user_rules:
                raise RelayError(f"{len(dropped)} rule(s) would be removed; review the list above and re-run with --confirm-drop-user-rules")
            write_candidate(args.out, relay_mod.dumps(base), protect=[args.config], replace_candidate=args.replace_candidate)
            print(f"OK: wrote {args.out} (dropped {len(dropped)} rule(s)); review it, then run check-base")
            return 0
        base, gen = _load(args.base), _load(args.relay)
        local = _load(args.local) if args.local else None
        final = compose(base, gen, local)
        protect = [args.base, args.relay, *([args.local] if args.local else []), *args.protect]
        write_candidate(args.out, relay_mod.dumps(final), protect=protect, replace_candidate=args.replace_candidate)
    except (RelayError, OSError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(f"OK: candidate {args.out} written, mode 0600 ({len(final['routing']['rules'])} routing rules). "
          "It is NOT installed; validate and activate it with install_xray_relay.py")
    return 0


if __name__ == "__main__":
    sys.exit(main())
