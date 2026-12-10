# custom-routes

This repository combines the public Throne `Bypass_Russia` profile with local
rules and publishes three generated files. Edit the sources under `rules/` and
`relay_rules.json`. GitHub Actions rebuild the outputs after relevant changes,
on manual dispatch, and every six hours.

| Output | Consumer | Update |
|---|---|---|
| [My_Bypass_Russia](https://raw.githubusercontent.com/DanilMartyniuk/custom-routes/main/generated/My_Bypass_Russia) | Throne | Keep this URL in the route profile and use **Fetch** |
| [My_Bypass_Russia_v2rayNG.json](https://raw.githubusercontent.com/DanilMartyniuk/custom-routes/main/generated/My_Bypass_Russia_v2rayNG.json) | v2rayNG | Fetch the JSON and import it under **Routing settings → Import rulesets from clipboard**. Locked rules survive import |
| [My_Bypass_Russia_XrayRelay.json](https://raw.githubusercontent.com/DanilMartyniuk/custom-routes/main/generated/My_Bypass_Russia_XrayRelay.json) | Xray relay and vpn4ctl | Pin the publication commit in vpn4ctl with `remnawave routes-sync <relay-key> --revision <SHA>`, or use `--file`. Add `--apply` to write the candidate. The adjacent `.meta.json` records conversion findings and input hashes |

The published paths now include `generated/`. Replace any saved root-level
URL in your client with the corresponding URL above.

## Rule sources

Each rule file contains one JSON object in Throne/sing-box syntax. The manifests under `profiles/` list file basenames in evaluation order, without the `.json` suffix.

| Source | Scope |
|---|---|
| `profiles/clients.json` | Ordered selection for both clients |
| `profiles/relay.json` | Ordered selection for the relay |
| `rules/ru-tlds.json`, `rules/ru-domains.json` | Shared domain rules |
| `rules/client-bittorrent.json` | Shared BitTorrent direct rule. Standalone Xray requires inbound sniffing |
| `rules/client-endpoints.json`, `rules/client-apps.json` | Client-only direct exceptions. Client endpoints are the public VPS addresses clients should reach outside the VPN tunnel |
| `custom_rules_v2rayng.json` | Optional native Android additions. Create this file as a JSON array if needed |
| `relay_rules.json` | Relay-only block, direct, and force-foreign overrides, DNS strategy, and conversion acknowledgements |

For a new rule, create `rules/<name>.json` and list its basename in the desired
manifest or both. Use Throne-exported field names such as `domain_suffix`,
`ip_cidr` and `process_name`. The client builders insert selected rules before
the upstream geo rule-set rule. v2rayNG skips unsupported client conditions
such as desktop process names and reports unmapped geo rule sets in the build
log.

## Relay build settings

`relay_rules.json` is checked-in input read by `build_xray_relay.py`. It sets
`IPOnDemand` for the standalone Xray profile and records the reviewed omission
of the upstream `geosite-ru` rule set, which has no verified mapping to the Xray
geodata used by the build. The empty `block`, `direct` and `force_foreign`
lists add no overrides. `profiles/relay.json` selects the individual rule sources.
Only the generated Xray JSON is loaded by vpn4ctl.

## Relay deployment

The relay output contains full standalone Xray routing, including
`relay-sec-nonpublic` for standalone deployments. vpn4ctl imports additional
block rules and leaves that standalone guard out of its managed overlay.
vpn4ctl owns its own private-network and tunnel endpoint blocks, along with
inbound-to-exit routing. To add a relay block for vpn4ctl, use `relay_rules.json`
under `block`. The current list is empty.

For standalone Xray, see [XRAY_RELAY.md](XRAY_RELAY.md) for the composer, installer,
validation tools, Xray/geodata pins, CI checks and routing contract.
