"""Exercise the installed GeoIP2 reader through Portwatcher with offline MMDB fixtures."""

import base64
import hashlib
import importlib.metadata
import importlib.util
import json
import os
import sys
import tempfile
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch


def check(application, fixtures):
    document = json.load(sys.stdin) if fixtures == "-" else json.loads(Path(fixtures).read_text())
    with tempfile.TemporaryDirectory(prefix="geoip-compat-") as temporary, ExitStack() as stack:
        directory = Path(temporary)
        databases = {}
        for kind, specification in document["databases"].items():
            data = base64.b64decode("".join(specification["base64"]), validate=True)
            assert hashlib.sha256(data).hexdigest() == specification["sha256"]
            path = directory / specification["file"]
            path.write_bytes(data)
            databases[kind] = path
        stack.enter_context(
            patch.dict(
                os.environ,
                {
                    "PW_GEOIP_CITY_DB": str(databases["city"]),
                    "PW_GEOIP_ASN_DB": str(databases["asn"]),
                    "PW_IPAPI_ENABLE": "0",
                    "PW_RDNS_ENABLE": "0",
                    "PW_ENABLE_EMAIL": "0",
                    "PW_ENABLE_PUSH": "0",
                },
                clear=True,
            )
        )
        for target in (
            "socket.socket.connect",
            "socket.create_connection",
            "socket.gethostbyaddr",
            "urllib.request.urlopen",
            "smtplib.SMTP",
        ):
            stack.enter_context(patch(target, side_effect=AssertionError("Unexpected network I/O")))
        spec = importlib.util.spec_from_file_location("portwatcher_geoip_check", application)
        app = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(app)
        try:
            ipv4 = app.geo_lookup_offline("81.2.69.160")
            assert ipv4 == {
                "country": "United Kingdom",
                "country_iso": "GB",
                "region": "England",
                "city": "London",
                "zip": "",
                "lat": 51.5142,
                "lon": -0.0931,
            }, ipv4
            ipv6 = app.geo_lookup_offline("2001:218::")
            assert ipv6["country_iso"] == "JP" and ipv6["city"] == "", ipv6
            assert ipv6["lat"] == 35.68536 and ipv6["lon"] == 139.75309, ipv6
            for ip, organization in (
                ("1.128.0.0", "Telstra Pty Ltd"),
                ("2001:1700::", "Sunrise Communications AG"),
            ):
                assert app.geo_lookup_offline(ip) == {"org": organization, "isp": organization}
            assert app.geo_lookup_offline("8.8.8.8") == {}
            assert app.geo_lookup_offline("127.0.0.1") == {}
            for kind, getter in (("city", app._get_city_reader), ("asn", app._get_asn_reader)):
                previous = getter()
                assert getter() is previous
                stamp = databases[kind].stat().st_mtime + 2
                os.utime(databases[kind], (stamp, stamp))
                assert getter() is not previous
            assert app.geo_lookup_offline("81.2.69.160") == ipv4
            app.GEOIP_CITY_DB = str(directory / "missing.mmdb")
            assert app.geo_lookup_offline("81.2.69.160") == {}
            corrupt = directory / "corrupt.mmdb"
            corrupt.write_bytes(b"not a MaxMind database")
            app.GEOIP_CITY_DB = str(corrupt)
            app._city_mtime = None
            assert app.geo_lookup_offline("81.2.69.160") == {}
            assert app.geo_lookup_offline("1.128.0.0")["org"] == "Telstra Pty Ltd"
        finally:
            for reader in (app._city_reader, app._asn_reader):
                if reader is not None:
                    reader.close()
    print(
        f"PASS GeoIP2 {importlib.metadata.version('geoip2')}: IPv4/IPv6 City/ASN, "
        "missing fields/addresses, cache, database reload and corrupt-database isolation"
    )


if __name__ == "__main__":
    check(*sys.argv[1:])
