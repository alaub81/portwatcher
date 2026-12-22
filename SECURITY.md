# Security policy

Report suspected vulnerabilities privately through
[GitHub private vulnerability reporting](https://github.com/alaub81/portwatcher/security/advisories/new).
Provide the image version/digest, architecture, minimal reproduction and impact.
Do not open a public issue or include real credentials, captured payloads or
personal connection data in public reports. Public configuration questions and
non-sensitive bugs belong in repository issues.

Security maintenance targets the latest stable release. Older releases can be
rebuilt manually when their exact-commit CI evidence qualifies; they do not
receive an independent support guarantee. Review release notes before updating.

Portwatcher observes inbound connections and can send IP addresses, DNS/GeoIP
metadata and payload snippets to configured notification services. Offline GeoIP
is the default; optional online enrichment and reverse DNS have separate data
flows. Snippet limits and control-character filtering do not redact credentials.
See the [configuration reference](docs/configuration.md) before exposing a listener.

CI, published-image checks and release scans report all severities. Fixable
CRITICAL findings block the shared Trivy gate; HIGH findings remain visible and
require assessment. Technical scan failures do not count as a clean image.
See [security scans](docs/security-scans.md) for reports and scoped exception policy.
