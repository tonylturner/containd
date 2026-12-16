# Config Format

Canonical JSON configuration for export/import and persistent state. The config
schema version is independent of the containd release version.

Full-config writes and validation reject unknown or duplicate top-level keys.
Names are case-sensitive: use `dataplane` and `schema_version`, not `dataPlane`
or `schemaVersion`. HTTP 400 responses name the offending key and suggest the
canonical spelling when it differs only by case. Nested-section compatibility
is unchanged.

Imports stage a candidate; commit is required to activate it. Failed commit,
commit-confirmed or rollback attempts to restore and reapply the pre-request
running document and IDS bank while retaining the candidate. Inspect the error body's
`restored`/`reapplied` fields rather than assuming recovery succeeded. Nft
ruleset failures are fatal, including missing `NET_ADMIN`; see the
[Orchestrator Client Contract](api-reference.md#orchestrator-client-contract).
Keep `dataplane.enforcement: true` to install firewall rules. The example below
shows the intentionally disabled mode, which updates the engine's in-memory
snapshot without installing firewall rules. Interface and service configuration
can still change.

In Configuration, save changes, review the diff, then use **Commit** to apply
or **Commit-confirmed** for automatic rollback unless you **Confirm** before
the deadline. Restoring a backup replaces saved changes, not active settings.
The policy wizard's **Review & Stage** step also saves for later review and
commit; it does not activate policy. Configuration tabs and JSON keys retain
their existing names.

**Review changes** leads with entity summaries, such as firewall rule counts
and named zone additions.
Lists with unique `id` keys (or `name` keys, such as zones and interfaces)
match items by that key rather than their position. Reordering is identified
separately from additions and removals; a pure reorder does not invent field
changes. Secret-only changes are identified without showing secret values. **Advanced**
opens exact field paths, old → new values, the redacted JSON diff and IDS bank fingerprints; the Overview
tab's **Advanced** section contains the block explorer. **Staged config**
keeps the raw JSON editor and **Copy running → staged**, and **Running config**
keeps the committed JSON viewer. **Validate**, next to **Save staged config**,
checks the current text without staging it or discarding unsaved edits.
Validation retains omitted or empty VPN secrets from the current candidate,
just like saving it, so redacted reads can be validated without re-entering
stored credentials. It does not return those secrets or change the revision.

**Commit** and **Commit-confirmed**, with its seconds field, are together at
the review in a persistent action bar. **Confirm** is prominent while a server-reported confirmation
deadline is pending. **Recovery** contains **Rollback** and explains that it
keeps the newer staged candidate; review that candidate before committing
again. **Factory reset** is a separate immediate action in **Recovery**:
type `NUCLEAR`, then confirm. It is revision-guarded, wipes configuration,
users and audit history, applies appliance defaults and resets the admin
login: training restores the default credentials; strict issues a new one-time
password (see [Deployment profiles](deployment-profiles.md)). TLS identity
files remain; in lab mode, lab web/API tokens remain valid.
Back up before resetting. The committed document is not proof of live traffic protection.
Exports, appliance backups and IDS bank backup/restore remain on Overview.

The shared attention area keeps traffic protection, startup recovery, missing
activity records and pending settings separate. Failures and unknown states
remain visible, with retry or repair links; healthy domains need no notice.
Protection causes stay inline, while **Technical details** contains the
observation time and identifiers. A successful configuration operation does not
clear an independent protection or activity-record failure.

Shared button disclosures open when saved non-default values arrive after the
page loads. Clearing the last such value does not close an editor the operator
is using, and an unchanged default does not override an explicit open/close
choice. In Configuration, **Advanced** and **Recovery** remain inspectable
when configuration reads fail; configuration mutation actions stay disabled.

## Demo and inspection runtime settings

`dataplane.dpiMock` and engine environment variable `CONTAIND_DPI_MOCK` enable
inspect-all DPI only. They do not generate events or start demo replay.
Management keeps the separate `auto`/`on`/`off` demo preference in `demo.json`
beside `config.db`, not in the configuration document. Start and Stop on the
Dashboard take effect without commit and persist across restarts.
`CONTAIND_DEMO_CAPTURES` selects the engine's capture directory, default
`/usr/share/containd/demo`; its manifest and capture hashes must validate.
See [recorded demo replay](services.md#recorded-demo-replay) for topology,
pacing, licensing and preference semantics.

## Concurrent edits

Whole-state CAS revisions are transport metadata, not configuration JSON
fields or schema versions. Every configuration read returns `X-Containd-Revision`
from the same snapshot as its document. Keep that opaque string with your draft and send it
as `X-Containd-If-Revision` when saving or importing. Successful writes return
their resulting revision; staged sequences must chain those acknowledgements.

The shared revision includes running, candidate, previous, confirmed-commit
state and IDS bank references. Secret-only and IDS-only edits invalidate it
just like visible settings. HTTP 428 means the precondition is missing; 400
with `config_revision_malformed` means its syntax is invalid; 412 means another
transition occurred. Keep your edits, reload and review before retrying.
Review the diff and use its revision for commit or commit-confirmed. Rollback
restores running but retains a newer candidate, and returns a fresh revision.
Reset and apply compensation also never reuse old tokens. A no-op boot repair
does not invalidate drafts. See the
[API client contract](api-reference.md#orchestrator-client-contract).

## Running generations and runtime readiness

`runningRevision` is a separately persisted, opaque identity for committed
running configuration and its resolved IDS bank. It is independent of the
whole-state `X-Containd-Revision` CAS token and runtime `applyId`; none can be
substituted for another or sorted to establish time. Candidate edits and
confirmation can change CAS without changing the running generation. A rollback,
reset or compensating restoration assigns a fresh generation even if the content
matches an earlier snapshot. Reopening unchanged storage preserves its identity;
legacy storage receives identities after content migrations, not from CAS.

Commit/commit-confirmed, rollback and reset success bodies return
`runningRevision`, `applyId` and `protection`. Confirm does not replay runtime.
Committed storage remains readable during delivery; reading it is not a runtime
readiness certificate. A durable transition guard preserves uncertainty across
restart rather than blindly certifying or replaying an incomplete restoration.
Failed commits still attempt immediate synchronous restoration and reapply;
inspect both recovery outcomes and correct unresolved uncertainty.

The authenticated [protection observation](api-reference.md#protection-observations)
separates **Desired configuration**, **Policy installed** and **Protecting now**.
Null installed/protecting revisions mean **Not verified**. Candidate saves do not
retarget protection, and HTTP success alone never means `ready`. Owner retries
continue on the same engine boot without repeatedly applying healthy services;
non-gating service failures stay visible even when traffic protection is ready.
Referenced file bytes have their own material lifecycle, not a new running
revision on each edit; explicit `SIGHUP` reload consumes changed material.

## Stored service faults

Stored-state replay, rollback and commit confirmation tolerate service-only
faults by applying an in-memory effective configuration. They still refuse
invalid firewall, scan-selection or management-path policy. The stored document
is preserved, including quarantined service settings.

Candidate saves, imports and commits reject new service faults. They permit a
fault only when the running document already faults that service and its section
is unchanged. This lets an operator repair firewall policy without first fixing
an unrelated service. New defaults and factory resets require fault-free
configuration. Validation previews use the same write rule. Schema migrations
preserve historical service content; boot repairs may change management defaults
but do not reassign interface names or change service sections.
See [Service faults](services.md#service-faults) for status and protection effects.

## Schema

The current schema is `0.1.12`. Back up before upgrading: 0.1.47 and earlier
cannot read schema 0.1.12; restore a pre-upgrade backup to downgrade.
See the [interface-name upgrade](update-policy.md#interface-name-upgrade) for
Compose changes, dropped device bindings and management exposure, and
[ordered policy upgrades](#ordered-policy-upgrades) for rule-order and
port-forward migration behavior. Schema 0.1.12 also drops the old DNS cache MB
field; see [DNS cache schema upgrade](update-policy.md#dns-cache-schema-upgrade).

This complete example uses schema `0.1.12`. It defines two routed networks and a
single TCP/80 allow rule. With enforcement enabled, other new forwarded
connections are denied. Enforcement is off until you enable it deliberately. Replace the illustrative interface row names and
addresses with your deployment's values before applying it. This is not the
Docker starter topology.

```json
{
  "schema_version": "0.1.12",
  "description": "Two-zone routed lab; adapt row names and addressing before committing",
  "system": {
    "hostname": "containd",
    "mgmt": {
      "listenAddr": ":8080",
      "enableHTTP": true,
      "enableHTTPS": true,
      "httpListenAddr": ":8080",
      "httpsListenAddr": ":8443",
      "tlsCertFile": "/data/tls/server.crt",
      "tlsKeyFile": "/data/tls/server.key"
    },
    "ssh": {
      "listenAddr": ":2222",
      "authorizedKeysDir": "/data/ssh/authorized_keys.d",
      "allowPassword": false
    }
  },
  "zones": [
    {
      "name": "it",
      "description": "IT network"
    },
    {
      "name": "dmz",
      "description": "DMZ"
    }
  ],
  "interfaces": [
    {
      "name": "it",
      "zone": "it",
      "addresses": [
        "192.168.1.1/24"
      ],
      "access": {
        "mgmt": true,
        "http": true,
        "https": true,
        "ssh": false
      }
    },
    {
      "name": "dmz",
      "zone": "dmz",
      "addresses": [
        "10.0.0.1/24"
      ],
      "access": {
        "mgmt": false,
        "http": false,
        "https": false,
        "ssh": false
      }
    }
  ],
  "dataplane": {
    "captureInterfaces": [
      "wan",
      "dmz"
    ],
    "enforcement": false,
    "enforceTable": "containd",
    "dpiMock": false
  },
  "routing": {
    "routes": [
      {
        "dst": "203.0.113.0/24",
        "gateway": "192.168.1.254",
        "iface": "it",
        "table": 0,
        "metric": 100
      }
    ]
  },
  "assets": [
    {
      "id": "plc-1",
      "name": "Boiler PLC",
      "type": "PLC",
      "zone": "dmz",
      "ips": [
        "10.0.0.10"
      ],
      "hostnames": [
        "plc1.lab.local"
      ],
      "criticality": "HIGH",
      "tags": [
        "boiler",
        "line-1"
      ]
    }
  ],
  "services": {
    "syslog": {
      "forwarders": [
        {
          "address": "192.0.2.10",
          "port": 514,
          "proto": "udp"
        }
      ]
    },
    "dns": {
      "enabled": false
    },
    "ntp": {
      "enabled": false
    },
    "dhcp": {
      "enabled": false
    },
    "vpn": {
      "wireguard": {
        "enabled": false
      },
      "openvpn": {
        "enabled": false
      }
    }
  },
  "firewall": {
    "defaultAction": "DENY",
    "nat": {
      "enabled": false
    },
    "rules": [
      {
        "id": "1",
        "description": "IT web access to DMZ",
        "sourceZones": [
          "it"
        ],
        "destZones": [
          "dmz"
        ],
        "sources": [
          "192.168.1.0/24"
        ],
        "destinations": [
          "10.0.0.0/24"
        ],
        "protocols": [
          {
            "name": "tcp",
            "port": "80"
          }
        ],
        "action": "ALLOW"
      }
    ]
  }
}
```

Notes:
- Serialized firewall rules always include `ics`; `{}` means the rule has no
  ICS predicate. Input rules may omit this field.
- `zones` must be unique. A zone name is 1 to 125 bytes without leading or
  trailing whitespace; enforcement names each zone's nftables interface set
  after it.
- `interfaces.zone`, when set, must reference an existing zone; addresses are CIDR strings.
- Each `interfaces[].name` is its kernel device name and must be a Linux interface name that nftables can match exactly: 1–15 bytes, without `/`, `:`, whitespace, control characters, `"`, `*` or `\`, and neither `.` nor `..`. So must each `services.dhcp.listenIfaces` entry of an enabled DHCP server that names a kernel device rather than a configured interface.
- `pcap.interfaces` accepts interface row names or literal kernel device names. Row names are kernel device names.
- `pcap.zones` captures every configured interface assigned to each listed zone; interface and zone selections are combined and deduplicated when capture starts.
- `pcap.filter.port` accepts one port (for example `"2404"`) or an inclusive range (for example `"1000-2000"`). It matches source or destination ports in TCP/UDP packets; it cannot be combined with `proto: "icmp"`.
- The live capture filter currently parses untagged Ethernet IPv4. Non-initial IPv4 fragments do not expose ports and therefore do not match a port filter.
- Capture start rejects unknown interfaces or zones, zones with no configured interfaces, and an empty selection. `GET /api/v1/pcap/status` reports the resolved kernel devices.
- `interfaces.addressMode` supports `static` (explicit CIDRs) and `dhcp` (best-effort; Docker commonly preconfigures IPs without DHCP).
- `interfaces.type` supports `physical` (default), `bridge` (with `members`), and `vlan` (with `parent` + `vlanId`). Parents and members must name configured rows; created VLAN/bridge devices use their row name.
- `interfaces.access` controls whether mgmt/ssh is reachable on that interface (omitted access settings use the default grants; localhost is always allowed).
- `services.dhcp` configures the built-in DHCP server. `authoritative` is a persisted boolean, default false when omitted. Requests for addresses this server cannot lease receive DHCPNAK only when authoritative, on directly attached served subnets; otherwise they receive no reply. Eligible INIT-REBOOT and renewal/rebinding requests receive DHCPACK and record a lease in both modes, even without a prior lease; relayed requests and requests selecting another server are ignored.
- `services.ntp.intervalSeconds` pins chrony polling when positive: round up to a power of two and clamp to 16–131072 seconds. Omitted or zero retains adaptive 64–1024 second polling. Runtime status reports the configured fixed interval (or null for adaptive polling) and min/max seconds; initial bursts may be faster.
- `services.vpn.wireguard` configures WireGuard. `services.vpn.openvpn` supports managed client/server modes.
- `services.vpn.openvpn.server.tunnelCIDR` is the client address pool allocated by the OpenVPN server. WireGuard uses static peer `AllowedIPs` and `addressCIDR` for policy targeting.
- Config backups are stored beside the config DB in `config-backups/` (normally `/data/config-backups/` in Compose) and can be created redacted or full (admin-only for unredacted).
- `assets` must have unique `id` and `name`; `zone` must reference an existing zone if set; `ips` are IPv4/IPv6 strings; `type` and `criticality` are enumerated strings.
- `dataplane` controls runtime capture/enforcement; values are pushed to the engine on commit/rollback.
  - `dpiEnabled` and `dpiIcsProtocols` control inspection. Enforce-effective ICS rules remain valid when DPI or their decoder is off, but drop their whole transport scope, for ALLOW and DENY alike. Enable DPI and the decoder to restore inspection. A nonzero `nfqueueGroup` is still required for enforce-effective ICS rules.
  - `dpiExclusions` of type `ip` or `cidr` drop matching traffic within enforce-effective ICS scopes; other traffic retains exclusion behavior. Rule warnings identify disabled inspection and overlapping exclusions. These combinations do not trigger boot recovery; management access and monitor-effective rules are unchanged.
  - `enforceTable` names the engine's nftables tables (default `containd`): `inet <enforceTable>` holds temporary blocks and connection revocations, `inet <enforceTable>_policy` holds the firewall policy, and `inet <enforceTable>_acct` holds routed cross-zone packet and byte counters that survive policy applies. The name starts with a letter or `_`, continues with letters, digits, `_` or `-`, and has at most 248 characters. It must not be an nft keyword such as `table`, `inet`, `ip`, `accept` or `drop`, which nft cannot address as a table name even quoted; keywords are lowercase, so `Table` is accepted. `containd_dhcp` is reserved for the DHCP redirect table.
- `routing` configures kernel routing when applying running config:
  - `routes` are installed via netlink (Linux only; IPv4 only). Route `table: 0`
    selects main; explicit tables use IDs 1–252.
  - `rules` are installed via netlink as basic policy-based routing (Linux only;
    src/dst CIDR selection, table IDs 1–252). Explicit priorities use 1–65535;
    priority 0 selects automatic priority starting at 10000. The reserved
    management path can reject overlapping rules at priority 1.
  - Every running-config apply converges entries marked with protocol 98,
    including deletion and empty intent. Identical foreign entries satisfy intent
    without taking ownership. A foreign route with the same destination, table,
    TOS and metric but a different next hop is journaled, replaced, and restored
    when that route leaves intent. Unsupported collisions fail with route details.
    See [routing ownership and upgrades](dataplane.md#routing-ownership-and-upgrades).
- `firewall.defaultAction` applies to forwarded traffic that no rule matches. It is `ALLOW` or `DENY`; omitted or empty means `DENY`, and any other value is rejected.
- `firewall.rules` must have unique `id`; `action` is `ALLOW`, `DENY`, `RESET`, `RATE_LIMIT` or `TAG` (see [Actions and precedence](policy-model.md#actions-and-precedence)). The first matching enforcing terminal rule in configured order wins; otherwise firewall.defaultAction applies. Monitor rules never decide.
  - `RATE_LIMIT` needs `rateLimit`: `{"packetsPerSecond": 100, "burst": 20}`, with `packetsPerSecond` 1–1000000 and `burst` 0–1000000 packets (0 means `packetsPerSecond`). Other actions reject `rateLimit`.
  - `TAG` needs `tag`, matching `^[a-z0-9][a-z0-9_.-]{0,31}$`, and takes no `schedule`; a config uses at most 32 distinct labels. Other actions reject `tag`.
  - `RESET`, `RATE_LIMIT` and `TAG` reject an `ics.protocol`; `RESET` is not a valid `firewall.defaultAction`.
  - `viaForwards` limits a rule to connections translated by any of the named
    port forwards. Every ID must exist in `firewall.nat.portForwards`; ordinary
    routed traffic to the same backend does not match this selector.
- Firewall rule objects, and their `rateLimit` objects, reject unknown and duplicate keys. Key spelling is exact; decoding errors identify the rule ID when available. This applies to full config, candidate, import, and rule patch JSON.
- `firewall.identityBindings` tags source addresses with identity labels for
  rule `identities`: `[{"ip": "10.0.0.5", "identities": ["operator"]}]`. Each
  entry binds one unicast IPv4 or IPv6 address, without a zone, at most once
  (an IPv4-mapped IPv6 address is its IPv4 address), to 1–16 distinct labels.
  A label is 1–64 bytes of printable UTF-8 without surrounding spaces. A
  configuration holds at most 4096 bindings. `/api/v1/identities` edits them in
  the candidate; see
  [Identity and schedule predicates](policy-model.md#identity-and-schedule-predicates).
- A rule `schedule` has `daysOfWeek` (`Sunday`…`Saturday`, empty for every day),
  `startTime` and `endTime` (24-hour `HH:MM`) and an IANA `timezone` (blank is
  UTC). Equal start and end times are rejected. Zone data ships with containd.
- `firewall.nat.enabled` enables source NAT (masquerade) from `sourceZones` out
  `egressZone` (default `wan`). When `sourceZones` is empty, configuration
  compilation selects every configured zone except the egress zone. Only zones
  with bound interfaces generate matches; custom zone names are supported.
- Each enabled `firewall.nat.portForwards` entry translates traffic arriving in
  its `ingressZone` to `destIp`/`destPort`; disabled entries generate no rules.
  The ingress zone must have bound interfaces. When source NAT is enabled,
  forwarded DNAT traffic is masqueraded only for that entry's translated target,
  using the route-selected egress interface rather than an assumed `lan` zone.
  The destination sees the firewall's egress address, ensuring a return path.
  Port-forward enablement is independent of `firewall.nat.enabled`; disabling
  source NAT leaves DNAT enabled and requires a routed return path.
  Translation does not grant firewall admission; see
  [Port-forward publication and deletion](policy-model.md#port-forward-publication-and-deletion).
- `protocols.port` accepts single ports or ranges (`"443"` or `"1000-2000"`).
- Syslog forwarders require address and port; proto `udp` or `tcp` (defaults to udp if empty).

Limitations:
- Routing/PBR supports IPv4 only. Unmarked rules installed before protocol-based
  ownership require manual upgrade cleanup; see the routing ownership guide.
- NAT supports postrouting masquerade and DNAT/port-forwarding.

## Traffic state sizing

The optional `dataplane.limits` object has three fields. Omitted or zero values
select the default **per field** without rewriting the saved configuration;
zero never means unlimited. Nonzero values outside the inclusive bounds fail
validation with the field name and bounds, including negative values.

| Field | Default | Minimum nonzero | Maximum |
| --- | --- | --- | --- |
| `maxFlows` | 16,384 directional slots | 1,024 | 262,144 |
| `maxTopTalkers` | 8,192 directional host-pair rows | 64 | 262,144 |
| `maxInspectionBytes` | 67,108,864 (64 MiB) | 8,388,608 (8 MiB) | 1,073,741,824 (1 GiB) |

Each connection reserves two flow slots: capacity is `maxFlows/2` connections,
not `maxFlows` sessions. Inspection bytes cover retained inspection allocations,
not engine memory. Protocol-specific table caps remain fixed; there are no
per-table knobs or fail-open/closed setting. See
[traffic state limits](dataplane.md#traffic-state-limits) for coverage and refusal
behavior.

For example: `"limits": {"maxFlows": 32768, "maxTopTalkers": 8192,
"maxInspectionBytes": 134217728}` inside `dataplane`. The UI exposes these under
**Firewall → DPI settings → Traffic state limits**, showing effective candidate
values and defaults. CLI `show dataplane` shows stored, effective and default
values; `set dataplane limits <field> <value>` stages a field. Commit to apply;
a change to effective limits rebuilds the dataplane and resets traffic state.

## Configuration lifecycle

Saving or importing validates and replaces the **candidate**; it does not change
the running appliance. Review the running/candidate diff, then commit to promote
and apply the candidate to the engine and services. A confirmed commit requires
confirmation before its deadline or the previous configuration is restored.
Rollback restores the previous running configuration. With a reserved management
path, unsafe changes and rollback targets are refused; see
[Reserved Management Path](management-reservation.md).

Exports are redacted by default. Only admins can request an unredacted export;
store full backups securely. Keep the persistent data volume as well as exported
JSON if you need users, audit history, or service files during recovery.

Restore old JSON backups with `POST /api/v1/config/import`. Only this endpoint
accepts the retired top-level `export` section for schemas `0.1.0`–`0.1.7`
(a missing schema means `0.1.0`), discarding it during migration. Other unknown
or duplicate top-level keys are rejected, as is `export` on newer schemas.
Ordinary config saves and validation do not accept `export`, even for old
schemas. Correct rejected keys and retry; a rejected import leaves the
candidate and running configuration unchanged.

## Ordered policy upgrades

Loading, importing or committing a configuration below schema `0.1.10` upgrades
it to ordered first-match policy. Potentially overlapping terminal rules are
reordered to preserve legacy precedence (ALLOW first, then DENY/RESET, ordered
by ID within each group); rules proven disjoint retain authored order where
possible. Rule reordering leaves `RATE_LIMIT` and `TAG` in their slots; generated
forward grants can shift rule positions. Running, candidate and previous banks
record their before/after rule IDs in durable
`config.ordered_policy.migrated` audit records.

Port forwards now translate only; firewall policy decides admission. For each
forward not already referenced by a `viaForwards` rule, migration generates a
forward-scoped ALLOW before existing terminals only when no enforcing ICS
transport scope overlaps. Full containment in an enforcing ICS scope generates
no grant. Partial or uncertain overlap generates no grant for **any** of that
forward's traffic, even outside the inspected subset, and records a warning.
Existing inspection rules and defaults still decide delivery, so migration does
not promise to preserve every former port-forward admission. Review rule order
and warnings before relying on a published service. See
[port-forward publication](policy-model.md#port-forward-publication-and-deletion)
for placement explanations and explicit permission authoring.

## Unsupported protocols during upgrade

When a saved configuration with schema below `0.1.8` is loaded, exact matches
to shipped built-in IDS rules for removed industrial protocols are removed
automatically; only the `enabled` setting may differ. Containd records the
removed rule IDs in an audit record when it persists the migrated configuration.
Edited copies and other references are not removed. A remaining reference to a
removed protocol starts the appliance in **management recovery**; the saved
configuration remains exportable, and committing a valid configuration repairs
the appliance.

The management API returns HTTP 400 with the applicable message below when a
new configuration contains an unsupported industrial protocol. Rejected
stage, import, commit, or rollback requests are all-or-nothing and do not
partially apply changes:

```text
rule <id> ics protocol "<name>" is not supported; supported: modbus, dnp3, iec104, cip
dataplane.dpiIcsProtocols: protocol "<name>" is not supported; supported: modbus, dnp3, iec104, cip
ids rule <id> proto "<name>" is not supported; supported: modbus, dnp3, iec104, cip
signature <id> protocol "<name>" is not supported; supported: modbus, dnp3, iec104, cip
```

The saved configuration is not silently rewritten beyond the unchanged
built-in IDS rules above. Correct other unsupported references and commit the
valid configuration to leave management recovery.

## Management HTTPS identity

When `system.mgmt.tlsCertFile` and `tlsKeyFile` are empty or resolve to the
legacy defaults `/data/tls/server.crt` and `/data/tls/server.key`, containd owns
one bundle: `/data/tls/server.pem` (mode 0600). The example above selects this
managed mode; no new configuration field is needed. The bundle contains the
certificate chain, leaf first, followed by its matching private key.

At first start without a bundle, containd imports a valid default-path legacy
pair. Missing or mismatched legacy files cause a fresh self-signed bundle to be
generated, with a log message. The legacy files remain untouched for downgrade.
Once a bundle exists, legacy files are ignored; an unreadable or invalid bundle
refuses HTTPS rather than overwriting the identity. Factory reset preserves both
TLS bytes and the saved managed/external choice.

Admins replace the managed identity with
`POST /api/v1/system/tls/cert`, sending `{"certPEM":"...","keyPEM":"..."}`.
The leaf certificate must include at least one DNS or IP subject alternative
name (SAN); a common name alone is not sufficient. An upload without a DNS or
IP SAN, or with a validity window outside the appliance's current UTC time,
returns HTTP 400 and leaves the existing bundle unchanged. The error includes
`NotBefore`, `NotAfter` and the current UTC time. For example, add a SAN when
generating a certificate with `-addext 'subjectAltName=DNS:<name>,IP:<addr>'`.

The pair is validated and published with one durable atomic rename; the listener
reads the bundle once at each reload. Failures before rename preserve the old
bundle. A failure to sync the directory after rename returns HTTP 500 with
**commit uncertain**: the new bundle is visible but its crash durability is not
confirmed. Inspect status before retrying; containd does not roll it back.
A successful upload reports `updated` when the bound HTTPS listener serves the
bundle, or `stored` with a warning when it takes effect at the next start.
Uploads never change saved paths.

Generated self-signed management identities include `localhost` and
`127.0.0.1` SANs. Strict refuses to start with a stored management certificate
that lacks a DNS or IP SAN. Training continues serving an existing SAN-less
identity and logs a warning with the replacement guidance; TLS status reports
it in `certificateWarning`. A SAN-less certificate encountered on reload does
not replace the last-good identity and is reported in `reloadError`.

An expired or not-yet-valid certificate does not prevent management from
starting in either profile: boot logs a warning naming the file, validity
window and current UTC time, and TLS status reports it in `certificateWarning`.
The bound listener may continue to serve that identity, but the loopback TLS
client reports an explicit validity-window error to callers such as the local
CLI's health command.
Replacing it through upload requires a certificate currently within its
validity window. An invalid certificate encountered on reload does not replace
the last-good identity and is reported in `reloadError`; replacing it with a
currently valid certificate recovers normally.

Handshakes check each file's device/inode, size and modification time. Unchanged
files are not reread or reparsed, including invalid replacements: status keeps
the remembered error and last-good public leaf until another identity change.
An in-progress reload does not block other handshakes from using the last-good
snapshot. Use atomic replacement for rotation; edits preserving all of those
metadata fields are not detected.

`CONTAIND_TLS_CERT_FILE` and `CONTAIND_TLS_KEY_FILE` override the corresponding
saved paths independently. Any resolved nondefault path selects **external,
read-only mode**, even under `/data`: containd never writes, chmods or generates
these files. Upload returns HTTP 409 naming the override and how to return to
managed mode. Unset both environment overrides and clear both saved paths (or
restore their legacy defaults) to enable managed uploads again.

For atomic external rotation, set **both paths to the same PEM bundle**. Mount
its containing directory read-only into containd, not the replaceable file inode,
and have the operator replace the bundle atomically in that directory. Separate
certificate and key files are also accepted, but cannot guarantee atomic
rotation: a mismatched or unreadable replacement keeps the last-good pair in
memory. With no readable, parseable matching pair at start, training disables
HTTPS and logs the reason; strict refuses startup instead of falling back to
HTTP. containd never
self-signs external paths. Changing source paths requires restart.

`GET /api/v1/system/tls` describes configured and bound files (both file fields
name `server.pem` in managed mode). Its always-present boolean `managed` uses
the upload policy's identity-mode predicate for the next-start configuration
and environment, not the bound listener; `false` means external read-only mode.
Do not infer mode from paths: explicitly selecting `server.pem` as both source
paths is external mode even at `/data/tls/server.pem`.
Served certificate metadata, SSH/console
pins and the local CLI runtime record use the listener's validated public-leaf
snapshot, not an independently read certificate. `reloadError` reports an invalid
rotation while the last-good identity remains served. Private keys are never
returned. A pin/rotation race fails verification; retry the operation rather than
disabling certificate verification.

The loopback HTTPS client performs ordinary certificate validity checks as well
as leaf pinning. An expired stored certificate can still be served and does not
by itself prevent strict startup, but loopback API calls such as the local CLI's
health command fail with `NotBefore`, `NotAfter` and the current UTC time until
a currently valid certificate is installed.

Strict overrides saved HTTP, HTTPS and HSTS enablement without rewriting saved
intent. TLS status includes `httpEnabledSource`, `httpsEnabledSource`,
`hstsEnabledSource` and overridden `*Saved` values, plus
`servedCertFingerprintSHA256` and `certFingerprintSHA256`. See
[deployment profiles](deployment-profiles.md) for write and migration rules.
The request-independent auth cookie policy and its source are reported as
`secureCookies` and `secureCookiesSource`; see the
[TLS status API](api-reference.md#reload-running-configuration-sighup).

## Additional CA bundle

`system.mgmt.trustedCAFile` selects the PEM bundle storage path, defaulting to
`/data/tls/trusted_ca.pem`. Uploads require a path under `/data`.
`POST /api/v1/system/tls/trusted-ca` is an immediate admin operation, not a
candidate edit:

- `{"pem":"-----BEGIN CERTIFICATE-----\n..."}` replaces the entire bundle.
  Every block must parse as an X.509 CA certificate with valid CA basic
  constraints. Root and intermediate CA certificates are accepted; leaf
  certificates, non-certificate blocks, malformed PEM and empty bundles are not.
- `{"clear":true}` clears the stored bundle. Do not combine it with nonblank PEM.
- A rejected upload leaves the previous file unchanged. Successful replacement
  is atomic, so readers cannot observe a partially written bundle.

System Settings offers **Upload CA bundle** and **Clear**. Clearing requires
confirmation because outbound TLS to private services may stop working; it
removes additional trust, not the OS trust store. TLS certificate, key and
trusted-CA paths are selected separately in **Advanced management access**
and must be staged and committed.

After storing the bundle, management sends its content and revision
(`sha256:<hex>`, or `none` when cleared) to the engine; the engine never reads
management's file. Every successful upload returns `200` with the stored
`revision`. Status `updated` requires a matching trust-owner acknowledgement,
not merely transport success. Status `stored` means the bytes are durable but
owner confirmation is pending; `warnings` and `X-Containd-Warnings` contain
`trust: owner acknowledgement pending`. Outstanding trust delivery is retried
automatically, and configuration apply/reload also reconciles it. The trust
subsystem publishes desired and acknowledged bundle revisions separately from
the running generation. `503` means the config store is unavailable and nothing
was stored.

The engine's antivirus clients trust the system roots plus this bundle:

- ICAP servers with `useTls` (from the next connection).
- FreshClam definition downloads (from the next run). The engine writes the
  system roots and the bundle to an engine-local file and passes it to the
  FreshClam process only, as `CURL_CA_BUNDLE`.

See [security limits](secure-by-design.md#additional-ca-bundle) for clients
that do not use it.

## API endpoints

See [API Reference](api-reference.md) for endpoints and the OpenAPI wire contract.
Configuration lifecycle and JSON examples are maintained on this page.

## Runtime connections

The Sessions page and `GET /api/v1/conntrack` show the kernel's IPv4 and IPv6
connections, including original and reply NAT tuples. A successful empty array
is a verified empty table; unavailable or interrupted netlink dumps return an
error with the backend reason. The engine needs Linux conntrack support and
`NET_ADMIN` in the traffic's network namespace. The list is capped at 5,000 rows.

Admins use `POST /api/v1/conntrack/kill` with the displayed original tuple:
`proto`, `src`, `dst`, then `sport` and `dport` for TCP and UDP, or `icmpId`,
`icmpType` and `icmpCode` for ICMP (IPv4) and ICMPv6 (IPv6). ICMP connections
are queries such as pings: echo requests are type 8 (ICMP) and 128 (ICMPv6).
`scope: connection` (default) revokes only that exact connection in both
directions; reconnecting from a fresh source port, or pinging with a new ICMP
identifier, is allowed. `scope: client-service` ends all that client's
connections to the original destination service and prevents reconnects for the
interval. For ICMP the service is the query type and code sent to that
destination, so client-service ends all of the client's pings to that host.
Neighbouring clients, services and transports remain unaffected, and ICMP
errors about other connections, such as destination unreachable, still pass.
`durationSecs` is 1–3600 seconds, default 60. These are runtime operations, not
candidate configuration changes, and require active nftables enforcement.
Revocations never refuse management traffic: the management listeners stay
reachable on the interfaces that grant management access, and the reserved
management listener stays reachable, even when their tuples are revoked.
Killing a management connection still deletes its kernel state, which can end
that one connection.

The response reports `revocationInstalled`, `blockedUntil`, `conntrackDeleted`
and counts/errors independently. Revocation is installed atomically before
state deletion. Matching TCP packets receive kernel-generated resets on each
endpoint's next packet; this is not confirmed endpoint closure. Matching UDP,
ICMP and ICMPv6 packets are dropped, including echo requests and replies
without connection state: ICMP that an operator `notrack` rule exempts from
connection tracking, and replies that arrive after the connection's state was
deleted. A failed revocation does not delete kernel state. Inspect each step
even on HTTP 200. Other protocols are visible but cannot be killed.

Revocations are kernel runtime state in the nftables table
`inet <enforceTable>`, not persisted configuration. They survive commits
and expire after their interval. Disabling enforcement or renaming
`enforceTable` removes them, and a recreated container starts without them.
