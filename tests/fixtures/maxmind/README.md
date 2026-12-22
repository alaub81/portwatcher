# Offline MaxMind test databases

`databases.json` contains the official `GeoIP2-City-Test.mmdb` and
`GeoLite2-ASN-Test.mmdb` fixtures from
[maxmind/MaxMind-DB](https://github.com/maxmind/MaxMind-DB/tree/139cf97d91ce0580741f7466a7eb34acc83ae940/test-data),
commit `139cf97d91ce0580741f7466a7eb34acc83ae940`.

These are synthetic upstream test databases, not production GeoLite downloads.
They are redistributed under the upstream MIT license in [LICENSE-MIT.txt](LICENSE-MIT.txt).
Their base64 encoding keeps the repository's text-file checks applicable;
the compatibility probe verifies each decoded SHA-256 checksum before use.

The probe runs inside each tested image, without network access or MaxMind
credentials. It checks Portwatcher's real IPv4/IPv6 City and ASN extraction,
missing fields/addresses, reader reuse, database reload and failure isolation.
Fixtures and the probe are outside the production image's build context.
