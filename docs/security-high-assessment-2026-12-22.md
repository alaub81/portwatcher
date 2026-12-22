# HIGH vulnerability assessment — 2026-12-22

## Scope and evidence

Assessment of [manual Security run 51132222250](https://github.com/alaub81/portwatcher/actions/runs/51132222250), workflow commit `6ee870f79190c922b5a5001ecf0cffc767efdf5f`.
The scan covers published images, not the current source build. Published Portwatcher is v1.0.3, source `635b94a2cc67692f93b1394249913999e55c155d`, Python 3.14.11. Main already uses Python 3.15 and GeoIP2 5; these changes are not published by a Security run.

| Image | Index digest scanned | HIGH package findings per architecture | Distinct CVEs |
| --- | --- | ---: | ---: |
| Portwatcher | `sha256:026b896f525fe31086730775fe64c3905ca730a7983e0f90391a7e9afddf344e` | 54 | 17 |
| GeoIP updater | `sha256:51e70dd6f16cd3e4d845ac02d09940b10772a75b9d741427d235a78570923c1d` | 36 | 26 |

Both architectures have identical sets of CVE/package/installed/fixed-version tuples. There are 43 distinct CVEs, not 180: 180 is the number of package findings across both architectures. The accompanying [CSV](security-high-findings-2026-12-22.csv) preserves all 180 package rows and their scan statuses.

Original artifact receipts (seven-day retention):

| Artifact | ID | ZIP SHA256 |
| --- | --- | --- |
| trivy-published-amd64-1 | 17579525326 | `23d947cc0eb4a5f4604ff8f09162ec6c2be1b731543be955ed6557abe1a1428a` |
| trivy-published-arm64-1 | 17578287254 | `023d6e481f5b4473661c3b194571ec2125a0b7a54ac47ed0716597e0ebaa4e5c` |

Fix versions below are the scan database's versions for the relevant distribution/ecosystem, not promises that a replacement vendor image exists. Upstream metadata and selected vendor advisories were checked on the assessment date. The GeoIP `latest` index was independently checked and still matches the scanned digest. Recording evidence digests does not change the project's Docker-tag policy.

## Decisions and next actions

- **Remediate GeoIP updater: 26 CVEs / 36 package findings per architecture.** All have fixed versions according to the reports. Prefer an updated official image, then pull/recreate the service and rescan both architectures. The checked official latest application release is [v8.0.0](https://github.com/maxmind/geoipupdate/releases/tag/v8.0.0); neither a version tag nor `latest` alone proves a fixed build. No clean replacement image was verified in this assessment.
- Its **10 Alpine CVEs / 20 package findings** require updated OS packages. Its **16 Go CVEs / 16 findings** require rebuilding the actual binary with a supported patched Go toolchain: the report's highest minimum fixes are Go **1.26.12 or 1.27.5**. Upgrading Alpine or installing a new Go executable next to the old binary cannot repair statically compiled code. An independently maintained image would be a separate maintenance decision, not an automatic switch.
- **Retain 16 Debian CVEs / 53 package findings temporarily**, because the report provides no fixed version for Debian 13. Prefer supported Debian/Python base updates; do not mix unstable packages into the stable image. Reduced exposure below is a reason for temporary retention, not proof that all vulnerable code is absent.
- **Treat the setuptools SBOM finding as a component-level false positive for this CVE (1 CVE / 1 finding)**. Both published architectures lack the affected setuptools PackageIndex; pip vendors only pkg_resources from that distribution. Do not add setuptools to requirements just to change this finding. A future pip/base update or removing unneeded packaging tools in a separately tested change can eliminate the inventory warning.

Review retained findings and upstream GeoIP availability by **2026-12-29**, or immediately when a replacement image/advisory is published. This is a recommended review date, not an approved risk exception. No vulnerability was suppressed, no exception approved, no production image changed, and no release created by this assessment. The existing fixable-CRITICAL gate remains unchanged; HIGH findings remain visible.

## Exposure and justification

Portwatcher runs as UID 10001, with a read-only root filesystem, all capabilities dropped and no-new-privileges in the checked Compose configuration. Its application does not invoke mount/nsenter, package installation, Perl archive processing or SQL. These controls limit exposure and consequences; they do not fix package vulnerabilities. Operator overrides or additional workloads invalidate this assessment.

The published arm64 image was inspected without network, host mounts or filesystem writes. The setuptools/SBOM checks were independently repeated on amd64 with the same result:

- `systemd-homed` executable is absent. The systemd CVE concerns that service; the scan matches its source package to installed libraries.
- `perl -MArchive::Tar` fails because the module is absent. The Perl source-package match does not establish that the affected archive parser is installed.
- `locale -a` lists only `C`, `C.utf8` and `POSIX`. The glibc advisory concerns CP1255/yi_US locale conversions. No matching application path was identified; reassess if locales or native dependencies change.
- `pip show setuptools` and `find_spec("setuptools")` find no installed setuptools. `/usr/local/lib/python3.14/site-packages/pip/_vendor/bom.cdx.json` lists setuptools 70.3.0, while pip vendors `pkg_resources`. The affected `setuptools.package_index.PackageIndex` is not present. A second Trivy scan with a fresh cache reproduces 53 OS findings plus this one SBOM-derived finding. Trivy itself warns about accuracy of third-party SBOMs.

The GeoIP updater has no published listening ports, but it does process remote download responses and uses an HTTP client. Current Compose does not apply Portwatcher's nonroot/read-only/capability restrictions to this sidecar. Therefore HTTP/DNS/TLS client findings deserve priority. Server-, template- and multipart-specific Go findings may have no application path, but no complete binary reachability analysis was performed: they are not blanket false positives. The [HTTPS proxy advisory](https://pkg.go.dev/vuln/GO-2026-7049) is conditional on proxy and connection reuse; deployment-specific proxy settings were not inspected. Hardening the sidecar is useful follow-up work but cannot replace updating the binary.

Primary references: [setuptools advisory, fixed in 78.1.1](https://github.com/pypa/setuptools/security/advisories/GHSA-5rjg-fvgr-3xxf), [Debian Perl postponement](https://security-tracker.debian.org/tracker/CVE-2026-9538), [Debian glibc status](https://security-tracker.debian.org/tracker/CVE-2026-146838), [Debian systemd status](https://security-tracker.debian.org/tracker/CVE-2026-16742), [Alpine zlib fixed package](https://security.alpinelinux.org/vuln/CVE-2026-85091), [Trivy image/SBOM behavior](https://trivy.dev/docs/latest/guide/target/container_image/), and upstream [GeoIP Dockerfile](https://github.com/maxmind/geoipupdate/blob/main/docker/Dockerfile) / [entrypoint](https://github.com/maxmind/geoipupdate/blob/main/docker/entry.sh). Mutable upstream links reflect the date checked, not immutable image provenance.

## Complete CVE decisions

Package versions and architecture details are in the CSV. Multiple packages in a row share the same CVE; counts below are per architecture. “Retain” always means temporary and visible pending a supported fix, not a gate exemption.

### portwatcher

| CVE | Packages (findings) | Fixed version in report | Assessment |
| --- | --- | --- | --- |
| [CVE-2025-47273](https://github.com/pypa/setuptools/security/advisories/GHSA-5rjg-fvgr-3xxf) | setuptools (1) | 78.1.1 | Component-level false positive: affected PackageIndex absent on both architectures; pip SBOM describes vendored pkg_resources. |
| [CVE-2025-69720](https://security-tracker.debian.org/tracker/CVE-2025-69720) | libncursesw6, libtinfo6, ncurses-base, ncurses-bin (4) | None for scanned distribution | Retain: no Debian 13 fix; no application terminal-processing path identified. |
| [CVE-2026-119373](https://security-tracker.debian.org/tracker/CVE-2026-119373) | libsqlite3-0 (1) | None for scanned distribution | Retain: no Debian 13 fix; application does not use SQLite/FTS/session/recover functions. |
| [CVE-2026-119374](https://security-tracker.debian.org/tracker/CVE-2026-119374) | libsqlite3-0 (1) | None for scanned distribution | Retain: no Debian 13 fix; application does not use SQLite/FTS/session/recover functions. |
| [CVE-2026-119379](https://security-tracker.debian.org/tracker/CVE-2026-119379) | libsqlite3-0 (1) | None for scanned distribution | Retain: no Debian 13 fix; application does not use SQLite/FTS/session/recover functions. |
| [CVE-2026-119586](https://security-tracker.debian.org/tracker/CVE-2026-119586) | libsqlite3-0 (1) | None for scanned distribution | Retain: no Debian 13 fix; application does not use SQLite/FTS/session/recover functions. |
| [CVE-2026-146838](https://security-tracker.debian.org/tracker/CVE-2026-146838) | libc-bin, libc6 (2) | None for scanned distribution | Retain: no Debian 13 fix; affected locale absent in inspected arm64 image. |
| [CVE-2026-154739](https://security-tracker.debian.org/tracker/CVE-2026-154739) | libsqlite3-0 (1) | None for scanned distribution | Retain: no Debian 13 fix; application does not use SQLite/FTS/session/recover functions. |
| [CVE-2026-154740](https://security-tracker.debian.org/tracker/CVE-2026-154740) | libsqlite3-0 (1) | None for scanned distribution | Retain: no Debian 13 fix; application does not use SQLite/FTS/session/recover functions. |
| [CVE-2026-16742](https://security-tracker.debian.org/tracker/CVE-2026-16742) | libsystemd0, libudev1 (2) | None for scanned distribution | Retain: no Debian 13 fix; systemd-homed absent in inspected arm64 image. |
| [CVE-2026-54369](https://security-tracker.debian.org/tracker/CVE-2026-54369) | libacl1 (1) | None for scanned distribution | Retain: no Debian 13 fix; no application ACL-management path identified. |
| [CVE-2026-76642](https://security-tracker.debian.org/tracker/CVE-2026-76642) | bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux (9) | None for scanned distribution | Retain: no Debian 13 fix; privileged mount/nsenter functions outside application behavior; capabilities dropped. |
| [CVE-2026-78408](https://security-tracker.debian.org/tracker/CVE-2026-78408) | bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux (9) | None for scanned distribution | Retain: no Debian 13 fix; privileged mount/nsenter functions outside application behavior; capabilities dropped. |
| [CVE-2026-78409](https://security-tracker.debian.org/tracker/CVE-2026-78409) | bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux (9) | None for scanned distribution | Retain: no Debian 13 fix; privileged mount/nsenter functions outside application behavior; capabilities dropped. |
| [CVE-2026-78410](https://security-tracker.debian.org/tracker/CVE-2026-78410) | bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux (9) | None for scanned distribution | Retain: no Debian 13 fix; privileged mount/nsenter functions outside application behavior; capabilities dropped. |
| [CVE-2026-91094](https://security-tracker.debian.org/tracker/CVE-2026-91094) | dpkg (1) | None for scanned distribution | Retain: no Debian 13 fix; no runtime source-package processing. |
| [CVE-2026-9538](https://security-tracker.debian.org/tracker/CVE-2026-9538) | perl-base (1) | None for scanned distribution | Retain: Debian postpones fix; Archive::Tar module absent in inspected arm64 image. |

### geoipupdate

| CVE | Packages (findings) | Fixed version in report | Assessment |
| --- | --- | --- | --- |
| [CVE-2026-107494](https://avd.aquasec.com/nvd/cve-2026-107494) | libcrypto3, libssl3 (2) | 3.5.10-r0 | Remediate: refreshed Alpine packages in vendor image; do not classify as unfixed. |
| [CVE-2026-107891](https://avd.aquasec.com/nvd/cve-2026-107891) | musl, musl-utils (2) | 1.2.6-r3 | Remediate: refreshed Alpine packages in vendor image; do not classify as unfixed. |
| [CVE-2026-111943](https://pkg.go.dev/vuln/GO-2026-6809) | stdlib (1) | 1.26.10, 1.27.3 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-124709](https://avd.aquasec.com/nvd/cve-2026-124709) | libcrypto3, libssl3 (2) | 3.5.9-r2 | Remediate: refreshed Alpine packages in vendor image; do not classify as unfixed. |
| [CVE-2026-124747](https://avd.aquasec.com/nvd/cve-2026-124747) | busybox, busybox-binsh, ssl_client (3) | 1.37.0-r35 | Remediate: refreshed Alpine packages in vendor image; do not classify as unfixed. |
| [CVE-2026-140044](https://avd.aquasec.com/nvd/cve-2026-140044) | busybox, busybox-binsh, ssl_client (3) | 1.37.0-r32 | Remediate: refreshed Alpine packages in vendor image; do not classify as unfixed. |
| [CVE-2026-14456](https://avd.aquasec.com/nvd/cve-2026-14456) | libcrypto3, libssl3 (2) | 3.5.8-r0 | Remediate: refreshed Alpine packages in vendor image; do not classify as unfixed. |
| [CVE-2026-32316](https://avd.aquasec.com/nvd/cve-2026-32316) | jq (1) | 1.8.2-r0 | Remediate: refreshed Alpine packages in vendor image; do not classify as unfixed. |
| [CVE-2026-33818](https://pkg.go.dev/vuln/GO-2026-5972) | stdlib (1) | 1.25.13, 1.26.6, 1.27.0-rc.3 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-38754](https://avd.aquasec.com/nvd/cve-2026-38754) | busybox, busybox-binsh, ssl_client (3) | 1.37.0-r33 | Remediate: refreshed Alpine packages in vendor image; do not classify as unfixed. |
| [CVE-2026-39821](https://pkg.go.dev/vuln/GO-2026-5026) | stdlib (1) | 1.25.13, 1.26.6, 1.27.0-rc.3 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-40164](https://avd.aquasec.com/nvd/cve-2026-40164) | jq (1) | 1.8.2-r0 | Remediate: refreshed Alpine packages in vendor image; do not classify as unfixed. |
| [CVE-2026-46600](https://pkg.go.dev/vuln/GO-2026-5942) | stdlib (1) | 1.26.6, 1.27.0-rc.3 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-56853](https://pkg.go.dev/vuln/GO-2026-6089) | stdlib (1) | 1.25.13, 1.26.6, 1.27.0-rc.3 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-56858](https://pkg.go.dev/vuln/GO-2026-6091) | stdlib (1) | 1.25.13, 1.26.6, 1.27.0-rc.3 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-56859](https://pkg.go.dev/vuln/GO-2026-6088) | stdlib (1) | 1.25.13, 1.26.6, 1.27.0-rc.3 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-56860](https://pkg.go.dev/vuln/GO-2026-6218) | stdlib (1) | 1.25.13, 1.26.6, 1.27.0-rc.3 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-56862](https://pkg.go.dev/vuln/GO-2026-6090) | stdlib (1) | 1.25.13, 1.26.6, 1.27.0-rc.3 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-78667](https://pkg.go.dev/vuln/GO-2026-6609) | stdlib (1) | 1.26.9, 1.27.2 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-78669](https://pkg.go.dev/vuln/GO-2026-6611) | stdlib (1) | 1.26.9, 1.27.2 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-85091](https://avd.aquasec.com/nvd/cve-2026-85091) | zlib (1) | 1.3.2-r1 | Remediate: refreshed Alpine packages in vendor image; do not classify as unfixed. |
| [CVE-2026-97031](https://pkg.go.dev/vuln/GO-2026-6607) | stdlib (1) | 1.26.9, 1.27.2 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-97044](https://pkg.go.dev/vuln/GO-2026-7051) | stdlib (1) | 1.26.12, 1.27.5 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-97048](https://pkg.go.dev/vuln/GO-2026-7037) | stdlib (1) | 1.26.12, 1.27.5 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-97049](https://pkg.go.dev/vuln/GO-2026-7039) | stdlib (1) | 1.26.12, 1.27.5 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |
| [CVE-2026-97053](https://pkg.go.dev/vuln/GO-2026-7049) | stdlib (1) | 1.26.12, 1.27.5 | Remediate: vendor binary rebuild with patched Go; retain only pending replacement, not technically unfixable. |

