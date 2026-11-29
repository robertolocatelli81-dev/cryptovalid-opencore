# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities **privately** via GitHub's
"Report a vulnerability" (Security tab → Advisories) on this repository.
If that is unavailable, open an issue *asking for a private contact channel*
without disclosing details.

- You will receive an acknowledgement as soon as reasonably possible
  (best effort — this is an independently maintained open-source project,
  not a staffed security team; no SLA is promised).
- Coordinated disclosure is preferred: please allow a reasonable window
  for a fix before publishing details.
- Verified fixes are released with a changelog entry crediting the
  reporter (unless anonymity is requested).

## Supported versions

Only the **latest tagged release** receives security fixes.

## Supply-chain transparency (CRA-aligned practice)

Each release ships a **CycloneDX SBOM** and a hash-chained **CRA-style evidence
pack** as release assets. Honest scope: this project is non-commercial open
source (outside the EU Cyber Resilience Act's obligations for commercial
products); the artifacts demonstrate the evidence practice the tools themselves
implement — they are not a legal conformity claim.

## Downstream commercial use

If you integrate this software into a commercial product placed on the EU market,
CRA obligations for that product are **yours** as its manufacturer; nothing here
transfers or discharges them.

## The owner name in older source archives

The source archives (`.tar.gz`) of some releases were built on the author's machine and record the name of the
local account as the owner of every file in their tar headers (`uname` and `gname`). They hold no key, token or
password; of the machine they record that name, the numeric ids 1000 and the times of the files. The files inside
are those of the tag, but README.md in 0.9.2 plus the metadata the build adds. They stay as they were published:
replacing them would change hashes that users may have pinned, and PyPI does not allow a published file to be
replaced. Counted on 29 November 2026 by reading the tar headers of every `.tar.gz` attached to a GitHub release
and of every sdist on PyPI:

- GitHub releases: 0.9.2, 0.9.3, 0.9.4, 0.10.0, 0.10.1, 0.10.2, 0.11.0, 0.11.1, 0.11.2, 0.11.3, 0.11.4, 0.12.0, 0.13.0, 0.14.0, 0.15.0, 0.15.1, 0.16.0, 0.16.1, 0.16.2, 0.17.0, 0.17.1, 0.17.2, 0.18.0, 0.18.1, 0.19.0, 0.20.0, 0.20.1, 0.20.2, 0.20.3, 0.21.0, 0.22.0, 0.23.0, 0.24.0.
- PyPI: 0.23.0, 0.24.0.

Wheels are zip files and carry no owner name. From 0.25.0 the source archive has empty owner names.
