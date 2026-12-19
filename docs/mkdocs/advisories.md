# Advisories and CSAF

The [security policy](https://github.com/tonylturner/containd/blob/main/SECURITY.md)
is the canonical source for private vulnerability reporting and coordinated
disclosure. This page indexes published advisories and their machine-readable
artifacts.

## Published advisories

| ID | Issue | Severity | Fixed version |
| --- | --- | --- | --- |
| [containd-2026-001](https://github.com/tonylturner/containd/blob/main/security/csaf/advisories/containd-2026-001.json) | Inherited Debian 12 CVEs in the v0.1.16 management image | HIGH | v0.1.17 (Wolfi migration) or later |
| [containd-2026-002](https://github.com/tonylturner/containd/blob/main/security/csaf/advisories/containd-2026-002.json) | Forged audit actors and source provenance through untrusted X-User and X-Source headers | LOW (X-User CVSS 3.1: 2.7; X-Source not scored) | v0.1.42 (X-User); v0.1.43 (X-Source) |
| [containd-2026-003](https://github.com/tonylturner/containd/blob/main/security/csaf/advisories/containd-2026-003.json) | Seventeen bundled ClamAV vulnerabilities exposed by HTTP antivirus scanning | HIGH overall (original seven: Cisco CNA CVSS 3.1: 7.5; additions: nine HIGH and one MEDIUM in Trivy) | None available; workarounds below |
| [containd-2026-004](https://github.com/tonylturner/containd/blob/main/security/csaf/advisories/containd-2026-004.json) | Uninspected Modbus and DNP3 traffic bypasses enforce-mode predicates | HIGH (CVSS 3.1: 7.5) | v0.1.44 |
| [containd-2026-005](https://github.com/tonylturner/containd/blob/main/security/csaf/advisories/containd-2026-005.json) | Six Go standard-library and x/net CVEs (five HIGH, one MEDIUM) | HIGH overall | v0.1.48 |

Use the advisory JSON for affected products/versions, remediation, references,
and revision history. A project identifier can exist before a CVE/GHSA is
assigned; use the identifiers actually recorded in each document.

Revision 3 distinguishes management 0.1.16 (affected) from 0.1.17 (fixed).
The engine existed in those releases, but its exact affected package set is not
established by runtime-base provenance alone; the advisory makes no engine
affected/fixed assertion.

Advisory 002 covers two management API header-trust flaws. The X-User issue
covers releases from 0.1.2-beta through 0.1.41: lab mode and static API tokens
did not overwrite the header-supplied audit actor, while normal authenticated
user sessions were unaffected. Upgrade management to 0.1.42, use normal user
sessions with lab mode disabled, or strip incoming `X-User` at a trusted reverse
proxy that clients cannot bypass. The separate X-Source issue affects releases
0.1.37 through 0.1.42 and allows a caller to forge audit source labels persisted
in records and forwarded to syslog; the label is not used for authorization.
Strip incoming `X-Source` at a trusted reverse proxy that clients cannot bypass,
or upgrade management to 0.1.43. The X-Source issue is not CVSS-scored because
the demonstrated impact is limited to audit metadata integrity and the privilege
level required to reach management operations varies by configuration. The
supported engine-only service does not register the management API, although
its executable also supports management modes.

Advisory 003 covers the evidenced management releases 0.1.17–0.1.23 and
0.1.25–0.1.50, and engine releases 0.1.35–0.1.50, for all seventeen CVEs.
Management 0.1.16 is affected by five of the original seven; its ClamAV 1.4.3
lacks the vulnerable 1.5-only ZIP code for CVE-2026-20337/20338. The ten additions
are not assessed for that Debian release. No claim is made for releases without
package evidence, unpublished releases or inventories without ClamAV.
The 0.1.50 scope follows the release package configuration and the Wolfi
package indexes at `apk.cgr.dev/chainguard` (the image repository) and
`packages.wolfi.dev/os`, checked on 2026-12-19; both images still install
ClamAV 1.5.2-r7. On 2026-06-08 Wolfi moved the clamav-1.5 package
definition to Chainguard's enterprise packages, so the public indexes are not
expected to publish 1.5.5.
Revision 6 adds nine HIGH findings in URL processing, CHM scanning, PE/Yoda's
Crypter unpacking, InstallShield parsing, OLE2 parsing, CHM LZX decoding,
UPX unpacking and XAR GZIP parsing. It also includes CVE-2026-76422
(logging format string; Cisco CNA 7.5 HIGH, Trivy MEDIUM), which requires debug
logging enabled.
Like the original seven, these additions include all CVEs for the corresponding
Wolfi secdb fix, not just those above the scheduled scan's severity threshold.
In **System > Services > Antivirus**, clear **Scan HTTP uploads** and
**Scan HTTP downloads**, or disable **Enable AV/ICAP scanning**; save the
candidate and commit it. Alternatively use **Remote scanner (ICAP)** with an
independently maintained backend. Disabling inspection removes that protection.
No fixed containd image is available as of 2026-12-19. Wolfi secdb lists
1.5.5-r0 as fixed for the ten new CVEs, but the x86_64 and aarch64 package
indexes at both repositories publish only through 1.5.2-r7. The original seven
have upstream fixes in ClamAV 1.5.4 (and 1.4.6 for the five affecting that line);
fixing the complete advisory requires the updated package and a new image.
The image scan gate accepts these known-affected findings with no fix available
within the triage range 0.1.42–0.1.50. Acceptance expires at `before: "0.1.51-0"`,
so 0.1.51 and its prereleases are not covered unless triage is deliberately
extended. The VEX still marks the findings `known_affected`, not fixed or
unaffected. A remediation path is under evaluation.
See [AV settings](services.md#av) and the advisory for exact scope.

Advisory 004 covers the combined management appliance and standalone engine
from 0.1.37 through 0.1.43. With DPI or the relevant decoder off, or an
overlapping IP/CIDR DPI exclusion, enforce-mode Modbus and DNP3 rules could
admit traffic on transport scope alone: a read-only ALLOW admitted writes,
and a DENY on a DNP3 operate admitted it. Source history establishes 0.1.37
as affected; engine-level reproduction confirmed 0.1.39 and 0.1.42. Earlier
versions remain untested, not declared unaffected. IEC 104 rejected these
configuration conflicts through validation instead.
Keep DPI and the relevant decoder enabled and remove overlapping IP/CIDR DPI
exclusions, or replace affected rules with explicit transport-level DENY rules
without ICS predicates. A transport DENY blocks otherwise permitted reads too.
Upgrade to 0.1.44 or apply a workaround.
The fix drops uninspectable enforce traffic for ALLOW and DENY alike, with
configuration warnings rather than rejection. See [ICS DPI](ics-dpi.md) and the
advisory for scope, version evidence and CVSS rationale.

## Discovery and downloads

- The appliance serves `/.well-known/security.txt`. Its CSAF entry points to
  the [canonical external metadata URL](https://tonylturner.github.io/containd/.well-known/csaf/provider-metadata.json);
  CSAF metadata and documents are not embedded in the appliance.
- [Advisory sources](https://github.com/tonylturner/containd/tree/main/security/csaf/advisories)
  are versioned in the repository. A GitHub source directory is not an HTTP
  advisory distribution directory.
- [GitHub Releases](https://github.com/tonylturner/containd/releases) attach
  `csaf-documents.tgz`: generated provider metadata, published advisories and
  release VEX for the exact management/engine digests and supported platforms.
  If scans and vendor triage have no statements, no empty VEX is emitted.
  The same archive is included in the `sboms` Actions artifact.

Release VEX combines every scan finding with applicable vendor triage. Untriaged
findings remain `under_investigation`; this does not mean safe or suppressed.
`known_affected` entries include remediation guidance. Justified
`known_not_affected` vendor statements and `known_affected` statements with a
`none_available` remediation suppress scanner findings, scoped to a product and
release range. The latter are explicitly accepted as known affected with no fix
available, naming the advisory where one exists. The exclusive `before` bound
expires the acceptance. `fixed`, `under_investigation` and known-affected
statements without `none_available` are not suppressed.
CI and release warn when the versioned changelog has
`### Security` without an advisory marking that version fixed. This warning
appears in GitHub annotations and the step summary but does not block publication.
Malformed inputs still fail.

Package assessments are scan-conditional: they appear only for the image and
platform where the scanner reports that identifier. Unconditional vendor
statements can also cover a release range without a scanner hit.

### v0.1.42–v0.1.50 package assessments

The vendor triage covers both images at the releases named below, not future
releases. The ClamAV assessment covers 0.1.42 through 0.1.50. The Go assessments
cover 0.1.42; 0.1.43 updates those dependencies, and its scan does not report
them:

- Seventeen ClamAV CVEs (CVE-2026-20337, -20338, -20339, -20345, -20346,
  -20347, -20348, -76411, -76414, -76415, -76416, -76417, -76421, -76422,
  -76430, -76515 and -76516) are `known_affected` when ClamAV-mode HTTP
  upload/download scanning is enabled; -76422 additionally requires debug
  logging enabled. Both images ship the package; the standalone engine owns
  clamd and the HTTP scanning gate, just as the engine in the combined appliance
  does. Disable ClamAV-mode HTTP scanning or use an independently maintained
  ICAP backend until a fixed image is available. Disabling scanning removes
  that inspection protection. On 2026-12-19 the Wolfi security database lists
  1.5.4-r2 for the original seven and 1.5.5-r0 for the ten additions, but
  neither architecture's package index publishes beyond 1.5.2-r7.
- GHSA-w67g-5rqw-f597 is `known_not_affected`: the shared binary uses WebSockets
  only as a server, and v1.5.1 uses cryptographic randomness for client masks.
- CVE-2026-78661 and CVE-2026-97045 are `known_not_affected`: a transitive
  dependency uses the HTML tokenizer, but the affected tree parser/renderer
  symbols are absent from the binaries. This is not a claim that the entire
  `x/net/html` package is absent.
- GO-2026-5932 is `known_not_affected`: the OpenPGP packages are not imported
  or linked; `x/crypto` is used for SSH and bcrypt.

The Go assessments combine govulncheck v1.9.0 symbol-level analysis for Linux
amd64/arm64 with source inspection. The WebSocket database entry marks broad
server APIs reachable; reachability alone does not establish the mask-key flaw.
The exact rationale and remediation statements are in
[`triage.json`](https://github.com/tonylturner/containd/blob/main/security/csaf/triage.json).

When an advisory or CSAF tool change merges to main, after each successful release,
and on manual dispatch, a workflow builds, validates and deploys a directory from
current advisories and all published release VEX archives. It has year
folders, `index.txt`, newest-first `changes.csv`, hashes and browsable listings.
Current source advisory revisions supersede archived copies. The metadata role
is `csaf_publisher`, not a claim of domain-root provider discovery.

The Pages uploader explicitly includes hidden files to preserve `.well-known`.
The maintainer must enable repository Pages with build type **GitHub Actions**
before the canonical URL is served. Release archives remain available separately.

The source format is CSAF 2.0. CI and releases run strict schema and mandatory
CSAF tests using a pinned local validator service. For authoring, triage,
filenames and local validation commands, see the
[CSAF contributor guide](https://github.com/tonylturner/containd/blob/main/security/csaf/README.md).
For applying fixes, see [Update Policy](update-policy.md).
