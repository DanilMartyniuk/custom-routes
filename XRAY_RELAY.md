# Xray relay routing

Native Xray `routing` rules for a **Russia-based terminating relay**:

```
client → Russian Xray relay → selected foreign Xray exit → Internet
```

The relay sends explicitly selected domestic traffic directly from Russia and everything else through a
foreign exit. Client-side routing (Throne, v2rayNG) exists separately and is not changed by anything here.

| File | Purpose |
|---|---|
| `generated/My_Bypass_Russia_XrayRelay.json` | **Generated.** `{"routing": {"domainStrategy", "rules"}}` fragment to merge into the server config |
| `generated/My_Bypass_Russia_XrayRelay.meta.json` | **Generated.** Upstream/input SHA-256, rule-set map, conversion report. No timestamps, so it is deterministic |
| `build_xray_relay.py` | Generator (fetch → convert → validate → atomic write) |
| `compose_xray_relay.py` | Operator-side, **unprivileged**: checks the base config, merges the relay rules, writes a protected *candidate* (never the live file) |
| `install_xray_relay.py` | Operator-side, **privileged and opt-in**: validates a candidate as the service user, installs it atomically with explicit owner/group/mode, restarts, rolls back on failure |
| `validate_xray_relay.py` | Validates the output with a real Xray binary and real geodata |
| `relay_rules.json` | Relay-only overrides (force-foreign / direct / block) and acknowledged unmapped rule sets |
| `xray_pins.json` | Pinned Xray tag + commit and the geodata source used in CI |
| `tests/` | Unit tests, differential semantics tests, installer tests, a packet-level behaviour test (synthetic policy or the real artifact), fixtures |
| `.github/workflows/xray-relay.yml` | Build → validate → publish (separate from `update.yml`) |

vpn4ctl consumes only additional block rules from this artifact. Its own profile
already has infrastructure IP guards and per-inbound exits. The standalone
`relay-sec-nonpublic` rule stays in this artifact for standalone consumers.

Raw URL of the generated file:
`https://raw.githubusercontent.com/DanilMartyniuk/custom-routes/main/generated/My_Bypass_Russia_XrayRelay.json`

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
| `foreign` | A **balancer** over the exit outbounds, with `fallbackTag` set to an explicit **blackhole** outbound (any tag; `block` is not required), so traffic is dropped, never sent direct, when every exit is down |
| `observatory` **or** `burstObservatory` | Exactly one. Its `subjectSelector` must cover **every** exit the balancer can pick (see below) |

The generator never writes or overwrites balancers or unrelated routing. `compose_xray_relay.py` enforces the contract
below and refuses to compose, with an error naming the offending rule, otherwise.

### Base routing rules (shadowing protection)

Xray stops at the first matching rule, and the base rules are placed **in front of** the generated policy. Any base rule
that can match `vpn-in` traffic therefore overrides the relay policy: a leftover `{"network":"tcp,udp","outboundTag":"direct"}`
would send *everything* out of Russia directly, and an old domestic list or an old foreign catch-all would hide the
generated block, force-foreign and custom rules. So every preserved base rule must be **infrastructure**:

* an explicit, non-empty `inboundTag` list that **does not contain** `vpn-in` (for example `["dns-in"]`);
* rejected, with the rule index/`ruleTag` and its JSON in the error: unscoped rules (including TCP/UDP catch-alls to `direct` or
  to a balancer), rules scoped to `vpn-in`, lists that mix `vpn-in` with other inbounds, old bypass rules, old catch-alls and
  rules from an earlier composition. Nothing is removed silently.

A server that currently carries user-routing rules in its config (the usual case when migrating) is therefore rejected until
those rules are deliberately removed. To produce an infrastructure-only base from the live configuration:

```
python3 compose_xray_relay.py extract-infra --config /etc/vpn-deploy/relay/xray.json --out ./base.json   # lists what would be dropped; exits 1
python3 compose_xray_relay.py extract-infra --config /etc/vpn-deploy/relay/xray.json --out ./base.json --confirm-drop-user-rules
python3 compose_xray_relay.py check-base --base ./base.json
```

The first command only prints the rules that can apply to `vpn-in`; the second writes the new file (mode 0600, never over
the source) and keeps the scoped infrastructure rules, balancers, outbounds, inbounds and all unrelated configuration.
Review `base.json` before using it. `jq` works too, e.g. keep only rules whose `inboundTag` is set and lacks `vpn-in`.

### The `foreign` balancer and its observation

`check-base` resolves the balancer the way Xray does (verified in the Xray source, 26.11.9): each `selector` entry is a
**prefix** of an outbound tag (`strings.HasPrefix`), and an empty string would match every outbound. It then requires:

* at least one candidate, and none of them `direct`, `block`, the fallback itself, or a `freedom`/`blackhole`/`dns`/`loopback`
  outbound (a "foreign" exit that is a `freedom` outbound would leave Russia directly);
* `fallbackTag` is an existing blackhole outbound;
* a strategy of `random`, `roundRobin`, `leastPing` or `leastLoad` (all read the same observatory feature in the source);
* exactly one of `observatory`/`burstObservatory` (both provide the same feature, so which one a balancer uses would be
  ambiguous), and its `subjectSelector` covers **every** candidate. Xray treats an exit the observatory does not know as alive,
  so an uncovered dead exit would never trigger the blackhole fallback.

Not verified by this tooling: that the observatory probe URL is reachable through your exits, and your exits' own transport
settings. The test fixtures use VLESS-style dummy exits (`tests/fixtures/base_server_dummy.json`) because `freedom` exits
are rejected by this very check.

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
| 1 | Deployment infrastructure / DNS routing, scoped to non-`vpn-in` inbounds | Your base config; kept **first** by `compose_xray_relay.py` | yours |
| 2 | Block non-public destinations (IPv4 and IPv6) | Generated, fixed | `relay-sec-nonpublic` |
| 2b | Relay-only `block` overrides | `relay_rules.json` → `block` | `relay-sec-override-block-N` |
| 3 | Deployment-specific exclusions (entry/exit/management) | Your private `--local` file | `local-excl-N` |
| 4 | Force-foreign exceptions | `relay_rules.json` → `force_foreign` | `relay-force-foreign-N` |
| 5 | Domestic/direct exceptions | `relay_rules.json` → `direct`, then the rules selected by `profiles/relay.json` | `relay-direct-override-N`, `relay-custom-N` |
| 6 | Upstream domestic geo/domain rules | Upstream `Bypass_Russia` | `relay-upstream-N` |
| 7 | TCP/UDP catch-all → `foreign` | Generated, fixed | `relay-catchall` |

Rules selected by `profiles/relay.json` keep their source order and their own outbound (a `proxy` or `block` rule there is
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

### Composing a candidate (unprivileged)

```
python3 compose_xray_relay.py compose --base ./base.json \
        --relay generated/My_Bypass_Russia_XrayRelay.json \
        --local ./relay_local.json \
        --protect /etc/vpn-deploy/relay/xray.json \
        --out ./candidate.json
```

`compose` only ever produces a **candidate**: a new file with mode 0600. It refuses to write through a symlink, to replace an
existing file (unless `--replace-candidate`), and to write to anything that is the same file as `--base`, `--relay`, `--local` or
any `--protect` path, judged by realpath (symlinks, also in parent directories, `..` and `.`) and by inode (hard links). Always
pass the live config as `--protect`. It does not read or change the live file's permissions.

Do **not** pass the generated file as a second `-config`: with Xray 26.11.9, merging two config files **replaces**
`routing.rules` (the last file wins; verified with `xray run -dump`), so it would silently drop your own rules.
The helper produces: base rules, then tier 2/2b, then local exclusions, then tiers 4–7. It keeps the base
balancers and outbounds untouched, sets `domainStrategy` from the generated file (and warns if yours differed),
and refuses to compose into a base that already contains relay rules. It deploys nothing and handles no secrets.

### Installing a candidate (privileged, opt-in): `install_xray_relay.py`

Why a separate step: a plain "write temp file, rename" resets the mode to 0600, and the service user (`vpnxray`) could no
longer read the config. The credentials must never be made world-readable as a workaround, so the installer sets **explicit**
owner, group and mode (default `root:vpnxray 0640`; world bits, setuid/exec bits are refused) on a file staged inside the
destination directory, so the final rename is atomic on one filesystem.

```
UNIT=<your systemd unit>           # e.g. the unit that runs Xray as vpnxray; not known to this repository
sudo python3 install_xray_relay.py --candidate ./candidate.json \
     --dest /etc/vpn-deploy/relay/xray.json --owner root --group vpnxray --mode 0640 \
     --service-user vpnxray --xray /usr/local/bin/xray --asset-dir /usr/local/share/xray \
     --restart-cmd "systemctl restart $UNIT" --health-cmd "systemctl is-active --quiet $UNIT"
```

`--dry-run` performs everything up to and including validation and then removes the staged file. The sequence:

1. refuse a symlink anywhere in the destination path, a candidate that is the live file (name, symlink or hard link), a
   world-writable destination directory, an unreadable/invalid candidate, owners/groups that do not exist;
2. stage the candidate with `O_EXCL` and the final owner/group/mode (at no moment wider than requested);
3. check by mode-bit analysis that the service user can traverse every parent directory and read the file;
4. run `xray run -test -c <staged>` **as the service user** (uid/gid/supplementary groups switched) with `XRAY_LOCATION_ASSET`
   set to the geodata directory the service actually uses; any failure leaves the live config untouched;
5. hard-link the live file as a backup (same inode, owner, group, mode), atomically `rename` the staged file over it, run
   `--restart-cmd` then `--health-cmd` (argv, never a shell; the health command is retried);
6. if restart or health fails, atomically restore the backup (original owner, group, mode, inode), run the restart command
   again, and exit non-zero. The previous config is kept as `<dest>.previous` after a successful install.

Chown needs root and so does validating as a different user; nothing else in this repository needs privileges, and CI never
installs anything on a server. Re-run `compose` and `install` after every refresh of the generated file.

`validate_xray_relay.py` checks that every tag used exists in the exact `.dat` files, and that real Xray accepts them.

## Conversion

Supported (Throne/sing-box → Xray): `domain_suffix` → `domain:`, `domain` → `full:`, `domain_keyword` → `keyword:`,
`domain_regex` → `regexp:` (RE2-incompatible constructs are rejected), `ip_cidr` → `ip` (normalized), `port` and
`port_range` → `port`, `network` → `network`, `rule_set` (mapped tags only), outbounds `proxy`/`direct`/`block`.

Semantics (sing-box docs, "Route Rule" default fields): a rule matches when
`(domain || domain_suffix || domain_keyword || domain_regex || geoip || ip_cidr || ip_is_private) && (port || port_range) && other fields`.
So domain matchers and `ip_cidr` are **alternatives (OR)** of one destination group, and that group is ANDed with port,
network and the remaining conditions. (An earlier version of this document and its test wrongly claimed AND.) Xray is
different: every field present in one rule is ANDed. The converter therefore emits **one Xray rule per alternative**, in this order and
immediately after each other so the source priority is unchanged:

1. a domain rule (`domain` = all domain matchers),
2. an IP rule (`ip` = the `ip_cidr` list),

each carrying a copy of the shared `port`/`network` conditions and scoped to `vpn-in`. The same applies to `rule_set` lists, which
become separate domain and IP rules. A name whose resolved IP is outside the rule's CIDR still matches the domain branch, so for
example `{"domain_suffix":["sensitive.ru"],"ip_cidr":["8.8.8.0/24"],"outbound":"proxy"}` placed before a broad `.ru`→direct rule keeps
`sensitive.ru` foreign. This holds for direct, foreign (`proxy`) and `block` targets and is checked by a differential test against a
reference sing-box evaluator and in packet-level tests. Only the client-LAN alternatives (`ip_is_private`, `ip_cidr` inside non-public
space) are dropped from a `direct` rule's destination group, which can only narrow it, and are reported as `client-lan-rule`.

**A rule is converted completely or not at all.** Dropping one condition and keeping the rest could turn a narrow
direct bypass into a broad one, so any unsupported condition excludes the whole rule and is reported.

| Excluded | Level | Why |
|---|---|---|
| Client process/application conditions (`process_name`, `process_path`, `process_path_regex`, `package_name`) | info | The relay cannot see which client process opened a connection |
| `ip_is_private` alternatives and `ip_cidr` entries in non-public space of a `direct` rule | info | Client LAN-direct is **not** translated into relay-direct; the relay blocks those ranges. Other alternatives of the same rule are kept |
| `hijack-dns` and other non-route actions | info | Client-specific |
| `protocol: bittorrent` | explicit direct exception | A standalone protocol-only `direct` rule selected by `profiles/relay.json` is supported. Upstream protocol rules are excluded |
| Other `protocol` conditions | warning | Depend on sniffing |
| `invert`, `source_*`, `ip_version`, `wifi_*`, any unknown condition | warning | No safe Xray equivalent |
| Unmapped rule sets (not acknowledged) | warning | See mapping table. On a non-direct rule the whole rule is excluded, since dropping part of a block rule would let traffic escape |
| Unsupported outbound names | warning | Only `proxy`/`direct`/`block` exist on the relay |

### Policy loss is fatal unless acknowledged

Warning-level exclusions of a rule that enforces **`block` or `proxy` (force-foreign)** are errors by default, and an
unsupported/unknown outbound name counts as security-relevant too: the run fails and the previously published artifact stays.
Only `direct` rules that cannot be converted remain warnings (losing one sends that traffic foreign, which is the safe
direction), and CI runs `build_xray_relay.py --fail-on-warning`, so an unreviewed warning blocks publication as well.
Intentional client-only exclusions (`client-action`, `client-process-rule`, `client-lan-rule`, `bittorrent-excluded`, `disabled`)
stay informational and are always reported; they cannot be acknowledged.

To accept a reviewed loss, add an entry to `relay_rules.json` that names the finding code and the **exact rule name**, with a reason:

```json
"acknowledged": {
  "rule_sets": ["geosite-ru"],
  "findings": [{"code": "unsupported-condition", "rule": "my rule name", "reason": "why this loss is acceptable"}]
}
```

An acknowledgement applies to that one rule only, is recorded as informational in the meta file, and a stale one is reported
(`unused-acknowledgement`). The excluded rule is still never partially applied. There is no setting that ignores all warnings.

Other fatal errors (CI fails, previous output kept): malformed upstream (including malformed Base64), invalid CIDR/port/domain/regex,
a rule with no conditions, an empty list, a leading-dot suffix (different sing-box semantics), unknown keys or conflicting outbounds
in `relay_rules.json`, any ineligible condition in `relay_rules.json` (it is strict), or upstream rule sets of which none could be mapped.

Base64: the upstream profile is decoded strictly. Standard **or** URL-safe alphabet (never mixed), trailing `=` optional but if
present it must be exactly right, no embedded whitespace (surrounding whitespace is trimmed), impossible lengths and non-canonical
trailing bits are rejected. Every failure is a `RelayError`; nothing relies on the permissive decoder whose lenient behaviour
Python 3.15 warns about, and no warning is suppressed globally.

Warnings appear as GitHub annotations and in the job summary; the report is also stored in the `findings` of the meta file.

`relay_rules.json` keys: `force_foreign`, `direct`, `block` (lists of rules in the same Throne field style; the section
sets the outbound), `domain_strategy`, `acknowledged.rule_sets`, `acknowledged.findings`. It never affects Throne or v2rayNG output.

## Pipeline

`.github/workflows/xray-relay.yml` runs on relevant pushes, manual dispatch and every six hours (`47 */6 * * *`).

1. Unit tests on Python 3.12, 3.13, 3.14 and 3.15 with `python -W error` (warnings are errors; no suppression anywhere).
2. Unit tests again in the build job, then generate into `build/` with `--fail-on-warning`: HTTPS only, 30 s timeout, 3 attempts,
   256 KiB cap, strict schema; fetches data only, never executes it. Upstream URL, SHA-256 and size are recorded in the meta file.
3. Build Xray from source at the pinned official tag (`xray_pins.json`), checked out and verified against the pinned
   commit SHA, compiled, and cached by commit. This is the one executable in the pipeline, used only to validate.
   Release binaries were not used because the commit pin is directly verifiable.
4. Fetch geodata at the `release` branch commit resolved at run time, size-bounded; log SHA-256.
5. Validate: tags exist in the `.dat` files; the generated routing is composed into a complete temporary config
   (dummy inbound, VLESS-style dummy exits, balancer, observatory; no credentials) and `xray run -test` must accept it; a negative
   control with a nonexistent tag must be rejected. **This is configuration validation only.**
6. Behaviour tests (real Xray on loopback), run twice: against a synthetic policy, and against **the generated artifact itself**
   (`--relay-file build/My_Bypass_Russia_XrayRelay.json`). Topology: a SOCKS inbound `vpn-in` on the relay; `direct` is a `freedom`
   outbound redirected to marker server D; the foreign exit is a real VLESS outbound to a second Xray process (VLESS inbound with a
   dummy UUID → `freedom` → marker server F); all DNS answers come from a static table with a catch-all and a dead loopback
   server, so nothing resolves or connects outside the machine. For each case the verdict needs **two independent proofs**: the relay's
   routing log (`Hit route rule: [rule] … detour [outbound]`) and the data actually arriving at the expected marker (or at none
   for a block), so an unreachable outbound can never pass as a block. Artifact mode derives its cases from the ordered rules in `profiles/relay.json` (sing-box
   semantics, not from the artifact), from `NON_PUBLIC_CIDRS` (first/second/middle/last address of every range, including special
   addresses `0.0.0.0`, multicast, broadcast, `::`, `::1`, plus IPv4-mapped ones), from samples read out of the real `geoip.dat` /
   `geosite.dat`, and from relay-only overrides where present. Both modes also kill the only exit and require the blackhole fallback
   (never direct, no data at marker D). The synthetic mode adds the mixed domain/IP regressions, local exclusions and the `IPIfNonMatch`
   contrast run.
7. Installer tests with a real service user under `sudo` on the runner (real chown, setuid/setgid subprocess, real Xray with the exact
   geodata pair); the same tests run mocked when not root, see "Validation scope" below.
8. Publish job (the only one with `contents: write`) runs only if everything above succeeded, commits the two files
   only if they changed, and retries with rebase because `update.yml` also pushes to `main`. `concurrency` serializes
   runs without cancelling one mid-publish. Commits made with the workflow token do not trigger workflows and the
   generated files are outside the push path filter, so there is no commit loop.

Any failure fails the run before the publish job, so the last good published files stay untouched. The generator also
writes atomically and only after every check passed.

## Local use

Supported Python: **3.12 – 3.15** (CI runs all four with warnings as errors; the code uses only the standard library).

```
python3 -W error -m unittest discover -s tests -v
python3 build_xray_relay.py --fail-on-warning     # writes the two generated files in the repo root
python3 validate_xray_relay.py --xray ./xray --geo-dir ./geo
python3 tests/behavior_xray_relay.py --xray ./xray --geo-dir ./geo
python3 tests/behavior_xray_relay.py --xray ./xray --geo-dir ./geo --relay-file generated/My_Bypass_Russia_XrayRelay.json
sudo XRAY_BIN=./xray XRAY_ASSET=./geo python3 -W error -m unittest tests.test_install -v   # real privileged installer tests
```

## Validation scope (what each test class proves)

| Test | Proves | Does **not** prove |
|---|---|---|
| `tests/test_*.py` (unit) | conversion, differential semantics (sing-box vs Xray reference evaluators in pure Python), base contract, observation coverage, candidate path safety, strict Base64, workflow gates | behaviour of the real Xray binary |
| `validate_xray_relay.py` | the exact pinned Xray accepts the composed config with the exact geodata pair; unknown tag rejected | routing decisions |
| `tests/behavior_xray_relay.py` | real Xray routing decisions and data flow for TCP over loopback, for a synthetic policy and for the real artifact | UDP, encrypted BitTorrent, real transport security/obfuscation (REALITY, TLS) between relay and exit, real DNS, reachability of real foreign hosts, behaviour inside real Russian ISPs |
| `tests/test_install.py` `MockedInstall` | path safety, ordering, metadata and rollback logic, with an injected command runner running as the current user | that another uid can read the file, or that real Xray accepts it |
| `tests/test_install.py` `PrivilegedInstall` | **real** chown, mode, traversal and read as a real service user, rollback restoring owner/group/mode, real `xray run -test` as that user with the exact geodata; skipped (never faked) when not root | the production systemd unit, SELinux/AppArmor policy, the production directory layout |

## Known limitations

- Geodata is not hash-pinned in the repository (it changes several times a day); the validated pair is logged per run.
- Behaviour tests cover TCP on loopback only; they are not a substitute for testing on the real deployment, and nothing here
  was deployed to or tested on a VPS.
- Throne rule sets and Xray geodata come from different publishers; equivalence is by category name.
- The selected BitTorrent rule sends recognized traffic through the standalone relay's
  `direct` outbound. The composer enables payload sniffing on `vpn-in` and keeps
  existing destination overrides. The infrastructure blocks and explicit force-foreign
  overrides retain higher priority. Encrypted or obfuscated BitTorrent can be missed.
  vpn4ctl currently imports block rules only, so this standalone direct rule does
  not change a Remnawave profile.
- Under `IPOnDemand` the relay resolves every requested name; see the trade-off above.
- Foreign-exit health is only as good as the observatory probe: the tooling checks coverage, not that the probe URL is reachable.
- Rollback after a failed restart is best effort: if the restart *after* the rollback also fails, the installer says so and the
  service needs manual attention.
- The unit name, config path and permissions of the real deployment were not available to this repository; the commands above use
  the stated `vpnxray` identity and `/etc/vpn-deploy/relay/xray.json`, with every value configurable.
- Xray behaviour described here was verified with Xray 26.11.9 (commit `676eaf6`); recheck after upgrading the pin.
