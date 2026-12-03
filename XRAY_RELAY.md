# Xray relay routing

Native Xray `routing` rules for a **Russia-based terminating relay**:

```
client → Russian Xray relay → selected foreign Xray exit → Internet
```

The relay sends explicitly selected domestic traffic directly from Russia and everything else through a
foreign exit. Client-side routing (Throne, v2rayNG) exists separately and is not changed by anything here.

| File | Purpose |
|---|---|
| `My_Bypass_Russia_XrayRelay.json` | **Generated.** `{"routing": {"domainStrategy", "rules"}}` fragment to merge into the server config |
| `My_Bypass_Russia_XrayRelay.meta.json` | **Generated.** Upstream/input SHA-256, rule-set map, conversion report. No timestamps, so it is deterministic |
| `build_xray_relay.py` | Generator (fetch → convert → validate → atomic write) |
| `compose_xray_relay.py` | Operator-side merge into a server config, with local exclusions |
| `validate_xray_relay.py` | Validates the output with a real Xray binary and real geodata |
| `relay_rules.json` | Relay-only overrides (force-foreign / direct / block) and acknowledged unmapped rule sets |
| `xray_pins.json` | Pinned Xray tag + commit and the geodata source used in CI |
| `tests/` | Unit tests, a packet-level behaviour test, fixtures |
| `.github/workflows/xray-relay.yml` | Build → validate → publish (separate from `update.yml`) |

Raw URL of the generated file:
`https://raw.githubusercontent.com/DanilMartyniuk/custom-routes/main/My_Bypass_Russia_XrayRelay.json`

## Output schema

```json
{
  "routing": {
    "domainStrategy": "IPOnDemand",
    "rules": [
      {"inboundTag": ["vpn-in"], "ip": ["0.0.0.0/8", "10.0.0.0/8", "…"], "outboundTag": "block", "ruleTag": "relay-sec-nonpublic"},
      {"inboundTag": ["vpn-in"], "domain": ["domain:ru", "domain:by", "domain:xn--p1ai"], "outboundTag": "direct", "ruleTag": "relay-custom-1"},
      {"inboundTag": ["vpn-in"], "domain": ["geosite:category-ru", "geosite:ru-available-only-inside"], "outboundTag": "direct", "ruleTag": "relay-upstream-1"},
      {"inboundTag": ["vpn-in"], "ip": ["geoip:ru"], "outboundTag": "direct", "ruleTag": "relay-upstream-2"},
      {"inboundTag": ["vpn-in"], "network": "tcp,udp", "balancerTag": "foreign", "ruleTag": "relay-catchall"}
    ]
  }
}
```

The file contains **only** `routing.domainStrategy` and `routing.rules`: no credentials, inbounds, outbounds,
balancers, transport settings or addresses. The generator and `validate_output()` reject anything else.
Every rule is scoped to `inboundTag: ["vpn-in"]` and has exactly one of `outboundTag` (`direct`/`block`) or
`balancerTag` (`foreign`). Imported `proxy` actions become `balancerTag: "foreign"`, never `outboundTag: "proxy"`.
Rule tags are unique and group the rules by tier (see below).

## What the consuming server must define

| Identifier | Required object |
|---|---|
| `vpn-in` | The authenticated client inbound |
| `direct` | `freedom` outbound for domestic traffic |
| `block` | `blackhole` outbound |
| `foreign` | A **balancer** over the exit outbounds, with `fallbackTag` set to a **blackhole** outbound, so traffic is dropped, never sent direct, when every exit is down |
| `observatory` / `burstObservatory` | Covering the exits. Xray 26.11.9 refuses to start a balancer that has `fallbackTag` without one (verified), and the fallback only triggers on observed failures |

The generator never writes or overwrites balancers or unrelated routing. `compose_xray_relay.py` checks these
requirements and refuses to compose if the base config is missing any of them.

Recommended hardening of the `direct` outbound (Xray's own post-resolution filter):

```json
{"tag": "direct", "protocol": "freedom",
 "settings": {"finalRules": [{"action": "block", "ip": ["geoip:private"]}]}}
```

Xray's documentation says `finalRules` is skipped if the outbound has `sockopt.dialerProxy`, and that without
explicit rules a built-in default already blocks private and reserved ranges for VLESS/VMess/Trojan/Shadowsocks/
Hysteria/WireGuard inbounds. State the rule explicitly anyway, so it does not depend on defaults.

## Rule priority

First match wins. Tiers, top to bottom:

| # | Tier | Source | `ruleTag` |
|---|---|---|---|
| 1 | Deployment infrastructure / DNS routing | Your base config; kept **first** by `compose_xray_relay.py` | yours |
| 2 | Block non-public destinations (IPv4 and IPv6) | Generated, fixed | `relay-sec-nonpublic` |
| 2b | Relay-only `block` overrides | `relay_rules.json` → `block` | `relay-sec-override-block-N` |
| 3 | Deployment-specific exclusions (entry/exit/management) | Your private `--local` file | `local-excl-N` |
| 4 | Force-foreign exceptions | `relay_rules.json` → `force_foreign` | `relay-force-foreign-N` |
| 5 | Domestic/direct exceptions | `relay_rules.json` → `direct`, then `custom_rules.json` in source order | `relay-direct-override-N`, `relay-custom-N` |
| 6 | Upstream domestic geo/domain rules | Upstream `Bypass_Russia` | `relay-upstream-N` |
| 7 | TCP/UDP catch-all → `foreign` | Generated, fixed | `relay-catchall` |

`custom_rules.json` rules keep their source order and their own outbound (a `proxy` or `block` rule there is
converted too). Custom rules come before all upstream rules, which differs slightly from Throne, where
upstream rules that precede the geo rule stay in front; none of those survive the relay conversion anyway.

The non-public block (`NON_PUBLIC_CIDRS`) covers 0/8, 10/8, 100.64/10, 127/8, 169.254/16 (including the
169.254.169.254 metadata address), 172.16/12, 192.0.0/24, 192.0.2/24, 192.88.99/24, 192.168/16, 198.18/15,
198.51.100/24, 203.0.113/24, 224/4, 240/4 (including limited broadcast), `::/128`, `::1/128`, `64:ff9b::/96`,
`100::/64`, `2001::/32`, `2001:db8::/32`, `2002::/16`, `fc00::/7` (including `fd00:ec2::254`), `fe80::/10`,
`fec0::/10`, `ff00::/8`. They are explicit CIDRs, not `geoip:private`, so this tier does not depend on geodata.
`::ffff:0:0/96` is deliberately absent: Xray rejects it because it normalizes IPv4-mapped addresses to IPv4,
and the behaviour test confirms `::ffff:10.0.0.1` is blocked.

## Local exclusions and merging into the server config

Real entry, exit and management addresses must not be in this public repository. Keep them in a **private file on
the server**, outside any git repository:

```json
{"block": [
  {"ip": ["198.51.100.7/32"], "network": "tcp", "port": "22"},
  {"domain": ["full:mgmt.example.net"]}
]}
```

Each item may use `domain`, `ip`, `port`, `network` (native Xray values); it is always blocked and scoped to `vpn-in`.

Merge with:

```
python3 compose_xray_relay.py --base /etc/xray/base.json \
        --relay My_Bypass_Russia_XrayRelay.json \
        --local /etc/xray/relay_local.json --out /etc/xray/config.json
xray run -test -c /etc/xray/config.json
```

Do **not** pass the generated file as a second `-config`: with Xray 26.11.9, merging two config files **replaces**
`routing.rules` (the last file wins; verified with `xray run -dump`), so it would silently drop your own rules.
The helper produces: base rules, then tier 2/2b, then local exclusions, then tiers 4–7. It keeps the base
balancers and outbounds untouched, sets `domainStrategy` from the generated file (and warns if yours differed),
and refuses to compose twice into the same base. It deploys nothing and handles no secrets. Re-run it after
every refresh of the generated file, and reload Xray yourself.

## domainStrategy: `IPOnDemand`

Per the Xray routing documentation, with `IPOnDemand` a domain destination is resolved with Xray's **built-in DNS
server** as soon as routing reaches a rule with an `ip` condition, and a rule matches if **any** resolved IP
matches. With `IPIfNonMatch`, domains are not resolved on the first pass, so a domain rule can match before any
IP rule is looked at.

Because the generated non-public block is the first IP rule, `IPOnDemand` resolves a requested name before the
domestic domain rules run and blocks it if any answer is non-public. This matters here because the policy
bypasses whole TLDs (`domain:ru`): under `IPIfNonMatch` a client could request `evil.ru`, whose DNS points at
`10.x`, and the `domain:ru` direct rule would match first. The behaviour test demonstrates both outcomes
(`IPOnDemand` blocks, `IPIfNonMatch` goes direct). Costs: the relay resolves every requested name (latency; lookups
for foreign-bound names are visible to the relay's resolver). Override via `domain_strategy` in `relay_rules.json`
(`IPOnDemand`, `IPIfNonMatch`, `AsIs`) if you accept that trade-off.

**`domainStrategy` does not configure secure DNS.** It only decides *when* Xray resolves. The server needs its own
`dns` section (trusted resolvers, DoH/DoT or local, whatever your policy requires). Routing also never changes the
real destination: the outbound dials again, so a name can resolve differently at dial time (DNS rebinding).

## Deployment-side protections that remain necessary

Routing rules are not a firewall. In addition:

- **Egress filtering after DNS resolution** on the `direct` outbound (`finalRules` above) and at the host firewall
  (nftables/iptables egress rules for private, loopback, link-local and metadata ranges, and for the relay's own
  management ports). This is what stops rebinding between the routing-time lookup and the dial-time lookup.
- Do not expose management interfaces on addresses a client could reach; use the local-exclusions file for the
  public addresses of your entry, exits and management hosts.
- Keep infrastructure DNS, health probes and exit probing on inbounds other than `vpn-in` (the generated rules
  never touch them), and place their rules in the base config (tier 1).
- Rate limits and abuse controls for the client inbound.
- Make sure the foreign balancer's fallback is a blackhole and test failover.

## Geodata

The rules use `geosite:` and `geoip:` tags, so the server needs matching **Xray `.dat` assets**. Throne/sing-box
`.srs` rule sets are a different binary format and are not Xray assets; no `.srs` file is used or converted.

- **Source used in CI and recommended:** [`runetfreedom/russia-v2ray-rules-dat`](https://github.com/runetfreedom/russia-v2ray-rules-dat), branch `release`
  (`geoip.dat`, `geosite.dat`). It has every tag used below. Plain v2fly `dlc.dat` lacks `ru-available-only-inside`.
- **Install:** place both files in Xray's asset directory (next to the binary, or the directory in `XRAY_LOCATION_ASSET`).
  Both files must come from the same provider.
- **Update:** download a fresh pair on a schedule, run `xray run -test -c config.json` against it, then restart/reload
  Xray. The tag list below is stable; a provider that drops a tag makes `-test` fail loudly.
- **Validated in CI against:** the commit of the `release` branch resolved at run time; its SHA-256 hashes are logged
  to the job summary of every run. They are not committed, because the provider republishes several times a day and
  that would create a commit every six hours.

### Rule-set mapping (only these are generated)

| Throne rule set | Xray tag | Evidence |
|---|---|---|
| `geoip-ru` | `geoip:ru` | Country code `RU` present in `geoip.dat` (upstream: MetaCubeX list; same category, different publisher, not byte-identical) |
| `geosite-category-ru` | `geosite:category-ru` | `CATEGORY-RU` present (upstream: MetaCubeX geosite, derived from the v2fly list; same category) |
| `geosite-ru-available-only-inside` | `geosite:ru-available-only-inside` | `RU-AVAILABLE-ONLY-INSIDE` present; upstream `.srs` is published by the same `runetfreedom` repo |
| `geosite-ru` | none | Upstream list comes from `hiddify/hiddify-geo`; neither v2fly nor runetfreedom has a `RU` geosite tag. Not mapped; acknowledged in `relay_rules.json` so it is reported as info, not warning |

"Equivalent" means same-named category in the chosen geodata; publishers' contents differ slightly. Any other
rule-set name appearing upstream is **reported as a warning** and is not generated; nothing is invented.
`validate_xray_relay.py` checks that every tag used exists in the exact `.dat` files, and that real Xray accepts them.

## Conversion

Supported (Throne/sing-box → Xray): `domain_suffix` → `domain:`, `domain` → `full:`, `domain_keyword` → `keyword:`,
`domain_regex` → `regexp:` (RE2-incompatible constructs are rejected), `ip_cidr` → `ip` (normalized), `port` and
`port_range` → `port`, `network` → `network`, `rule_set` (mapped tags only), outbounds `proxy`/`direct`/`block`.

Semantics: lists are OR in both systems; different fields in one rule are AND in both, so they stay in one rule.
A sing-box `rule_set` list is OR across sets, but Xray would AND a `domain` and an `ip` field in one rule, so each
rule set list becomes **separate** domain and IP rules.

**A rule is converted completely or not at all.** Dropping one condition and keeping the rest could turn a narrow
direct bypass into a broad one, so any unsupported condition excludes the whole rule and is reported.

| Excluded | Level | Why |
|---|---|---|
| Client process/application conditions (`process_name`, `process_path`, `process_path_regex`, `package_name`) | info | The relay cannot see which client process opened a connection |
| `ip_is_private` rules and direct rules whose `ip_cidr` touches non-public space | info | Client LAN-direct is **not** translated into relay-direct; the relay blocks those ranges |
| `hijack-dns` and other non-route actions | info | Client-specific |
| `protocol: bittorrent` | info | Needs inbound sniffing and encrypted/obfuscated traffic evades it. Not supported, even as opt-in |
| Other `protocol` conditions | warning | Depend on sniffing |
| `invert`, `source_*`, `ip_version`, `wifi_*`, any unknown condition | warning | No safe Xray equivalent |
| Unmapped rule sets (not acknowledged) | warning | See mapping table. On a non-direct rule the whole rule is excluded, since dropping part of a block rule would let traffic escape |
| Unsupported outbound names | warning | Only `proxy`/`direct`/`block` exist on the relay |

Fatal errors (CI fails, previous output kept): malformed upstream, invalid CIDR/port/domain/regex, a rule with no
conditions, an empty list, a leading-dot suffix (different sing-box semantics), unknown keys or conflicting
outbounds in `relay_rules.json`, any ineligible condition in `relay_rules.json` (it is strict: process rules, private
ranges in `direct`, unmapped rule sets all error), or upstream rule sets of which none could be mapped.

Warnings appear as GitHub annotations and in the job summary; `--fail-on-warning` makes them fatal. The report is also
stored in the `findings` of the meta file.

`relay_rules.json` keys: `force_foreign`, `direct`, `block` (lists of rules in the same Throne field style; the section
sets the outbound), `domain_strategy`, `acknowledged.rule_sets`. It never affects Throne or v2rayNG output.

## Pipeline

`.github/workflows/xray-relay.yml` runs on relevant pushes, manual dispatch and every six hours (`47 */6 * * *`).

1. Unit tests (`python -m unittest discover -s tests`).
2. Generate into `build/`: HTTPS only, 30 s timeout, 3 attempts, 256 KiB cap, strict schema; fetches data only, never
   executes it. Upstream URL, SHA-256 and size are recorded in the meta file.
3. Build Xray from source at the pinned official tag (`xray_pins.json`), checked out and verified against the pinned
   commit SHA, compiled, and cached by commit. This is the one executable in the pipeline, used only to validate.
   Release binaries were not used because the commit pin is directly verifiable.
4. Fetch geodata at the `release` branch commit resolved at run time, size-bounded; log SHA-256.
5. Validate: tags exist in the `.dat` files; the generated routing is composed into a complete temporary config
   (dummy inbound/outbounds/balancer/observatory, no credentials) and `xray run -test` must accept it; a negative
   control with a nonexistent tag must be rejected. **This is configuration validation only.**
6. Behaviour test: real Xray on loopback; connections through a SOCKS inbound tagged `vpn-in` exit through `freedom`
   outbounds that redirect to local marker servers, with a static DNS table. Checks domestic direct, foreign
   catch-all, geoip direct, force-foreign, every non-public class including IPv6 and IPv4-mapped, a domestic and
   a foreign name resolving to a private IP, and local exclusions with port scope. TCP only; UDP and sniffing are
   not exercised.
7. Publish job (the only one with `contents: write`) runs only if everything above succeeded, commits the two files
   only if they changed, and retries with rebase because `update.yml` also pushes to `main`. `concurrency` serializes
   runs without cancelling one mid-publish. Commits made with the workflow token do not trigger workflows and the
   generated files are outside the push path filter, so there is no commit loop.

Any failure fails the run before the publish job, so the last good published files stay untouched. The generator also
writes atomically and only after every check passed.

## Local use

```
python3 -m unittest discover -s tests -v
python3 build_xray_relay.py                       # writes the two generated files in the repo root
python3 validate_xray_relay.py --xray ./xray --geo-dir ./geo
python3 tests/behavior_xray_relay.py --xray ./xray --geo-dir ./geo
```

## Known limitations

- Geodata is not hash-pinned in the repository (it changes several times a day); the validated pair is logged per run.
- Behaviour tests cover TCP on loopback only; they are not a substitute for testing on the real deployment.
- Throne rule sets and Xray geodata come from different publishers; equivalence is by category name.
- BitTorrent bypass and any sniffing-based rule are intentionally unsupported.
- Under `IPOnDemand` the relay resolves every requested name; see the trade-off above.
- Xray behaviour described here was verified with Xray 26.11.9 (commit `676eaf6`); recheck after upgrading the pin.
