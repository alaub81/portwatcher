"""Offline behavior tests with fresh configuration and denied outbound I/O."""

import asyncio
import importlib.util
import io
import json
import os
import smtplib
import socket
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch
from urllib.error import URLError

APP = Path(__file__).resolve().parents[1] / "resources/portwatcher/portwatcher.py"


class ApplicationFixture:
    def setUp(self):
        super().setUp()
        stack = ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(patch.dict(os.environ, {}, clear=True))
        for target in (
            "socket.socket.connect",
            "socket.create_connection",
            "socket.gethostbyaddr",
            "urllib.request.urlopen",
            "smtplib.SMTP",
        ):
            stack.enter_context(patch(target, side_effect=AssertionError("Unexpected network I/O")))
        spec = importlib.util.spec_from_file_location("portwatcher_test", APP)
        self.app = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.app)


class ConfigurationTests(ApplicationFixture, unittest.TestCase):
    def test_defaults(self):
        self.assertEqual(self.app.PORT, 5555)
        self.assertEqual(self.app.HOST, "0.0.0.0")
        self.assertFalse(self.app.IPAPI_ENABLE)
        self.assertTrue(self.app.NOTIFY_IGNORE_LOOPBACK)

    def test_environment_values_and_fallbacks(self):
        with patch.dict(os.environ, {"PW_TEST": " 123 # explanation "}):
            self.assertEqual(self.app._env_int("PW_TEST", 7), 123)
        with patch.dict(os.environ, {"PW_TEST": "invalid"}):
            with self.assertLogs(level="WARNING"):
                self.assertEqual(self.app._env_int("PW_TEST", 7), 7)
                self.assertEqual(self.app._env_float("PW_TEST", 0.5), 0.5)
        for value in ("0", "false", "NO", "off"):
            with self.subTest(value=value), patch.dict(os.environ, {"PW_TEST": value}):
                self.assertFalse(self.app._env_bool("PW_TEST", True))
        self.assertEqual(self.app._env_raw("PW_ABSENT", "fallback"), "fallback")

    def test_secret_file_and_missing_file_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "smtp-password"
            path.write_text("test-password\n")
            with patch.dict(os.environ, {"PW_SMTP_PASS_FILE": str(path)}):
                self.assertEqual(self.app._env_secret("PW_SMTP_PASS", ""), "test-password")
                path.unlink()
                with self.assertLogs(level="WARNING"):
                    self.assertEqual(self.app._env_secret("PW_SMTP_PASS", "fallback"), "fallback")

    def test_ignore_loopback_private_and_custom_cidrs(self):
        for ip in ("127.0.0.1", "::1"):
            self.assertTrue(self.app._notify_suppress(ip))
        self.assertFalse(self.app._notify_suppress("8.8.8.8"))
        self.assertFalse(self.app._notify_suppress("invalid"))
        with patch.object(self.app, "NOTIFY_IGNORE_PRIVATES", True):
            self.assertTrue(self.app._notify_suppress("192.168.1.1"))
        networks = self.app._parse_cidrs("203.0.113.0/24, 2001:db8::/32 invalid")
        self.assertEqual(len(networks), 2)
        with patch.object(self.app, "NOTIFY_IGNORE_CIDRS", networks):
            self.assertTrue(self.app._notify_suppress("203.0.113.2"))
            self.assertTrue(self.app._notify_suppress("2001:db8::2"))

    def test_payload_auto_modes_control_characters_and_limit(self):
        self.assertEqual(self.app._payload_to_str(b"hello"), ("hello", "text", 5))
        self.assertEqual(self.app._payload_to_str(b"\x00\xff"), ("00 ff", "hex", 2))
        with patch.object(self.app, "PAYLOAD_MODE", "text"):
            self.assertEqual(self.app._payload_to_str(b"a\x1bb\x7f")[0], "a.b.")
            with patch.object(self.app, "PAYLOAD_MAX_CHARS", 4):
                self.assertEqual(self.app._payload_to_str(b"abcdefgh")[0], "abcd … (+4 chars)")
        with patch.object(self.app, "PAYLOAD_MODE", "base64"):
            self.assertEqual(self.app._payload_to_str(b"hello"), ("aGVsbG8=", "base64", 5))
        text, mode, size = self.app._payload_to_str(b"\x00" * 10000)
        self.assertEqual((mode, size), ("hex", 10000))
        self.assertLess(len(text), 650)

    def test_http_and_banner_classification(self):
        result = self.app._classify_probe(
            b"GET /example HTTP/1.1\r\nHost: example.invalid\r\nUser-Agent: test\r\n\r\n"
        )
        self.assertEqual(result["kind"], "http")
        self.assertEqual(result["http_host"], "example.invalid")
        self.assertEqual(result["http_ua"], "test")
        for payload, kind in (
            (b"", "none"),
            (b"SSH-2.0-test\r\n", "ssh"),
            (b"RFB 003.008\n", "vnc"),
            (b"+OK\r\n", "redis-like"),
            (b"unrecognized", "other"),
        ):
            with self.subTest(kind=kind):
                self.assertEqual(self.app._classify_probe(payload)["kind"], kind)

    def test_missing_offline_databases_and_private_addresses(self):
        self.assertEqual(self.app.geo_lookup_offline("8.8.8.8"), {})
        with patch.object(self.app, "GEOIP_CITY_DB", "/nonexistent/portwatcher-test.mmdb"):
            self.assertIsNone(self.app._get_city_reader())
        with patch.object(self.app, "_get_city_reader") as reader:
            self.assertEqual(self.app.geo_lookup_offline("127.0.0.1"), {})
            reader.assert_not_called()

    def test_offline_geo_extracts_city_and_asn(self):
        city = SimpleNamespace(
            country=SimpleNamespace(name="Germany", iso_code="DE"),
            subdivisions=[SimpleNamespace(name="Test region")],
            city=SimpleNamespace(name="Test city"),
            postal=SimpleNamespace(code="12345"),
            location=SimpleNamespace(latitude=49.0, longitude=8.0),
        )
        city_reader = Mock()
        city_reader.city.return_value = city
        asn_reader = Mock()
        asn_reader.asn.return_value = SimpleNamespace(autonomous_system_organization="Test ASN")
        with (
            patch.object(self.app, "_get_city_reader", return_value=city_reader),
            patch.object(self.app, "_get_asn_reader", return_value=asn_reader),
        ):
            result = self.app.geo_lookup_offline("8.8.8.8")
        self.assertEqual(result["country_iso"], "DE")
        self.assertEqual(result["city"], "Test city")
        self.assertEqual(result["org"], "Test ASN")
        self.assertEqual(result["lat"], 49.0)

    def test_online_geo_budget_cache_and_failure(self):
        data = json.dumps({"status": "success", "countryCode": "DE", "city": "Test"}).encode()
        with (
            patch.object(self.app, "IPAPI_ENABLE", True),
            patch.object(self.app, "IPAPI_BUDGET_PER_MIN", 1),
            patch.object(self.app, "urlopen", side_effect=lambda *a, **k: io.BytesIO(data)) as get,
        ):
            self.assertEqual(self.app.geo_lookup_online("8.8.8.8")["country_iso"], "DE")
            self.assertEqual(self.app.geo_lookup_online("8.8.8.8")["city"], "Test")
            self.assertEqual(self.app.geo_lookup_online("1.1.1.1"), {})
            self.assertEqual(get.call_count, 1)
        self.app.geo_lookup_online.cache_clear()
        with (
            patch.object(self.app, "IPAPI_ENABLE", True),
            patch.object(self.app, "urlopen", side_effect=URLError("offline")),
        ):
            self.assertEqual(self.app.geo_lookup_online("8.8.8.8"), {})

    def test_online_geo_disabled_and_merge_preserves_offline_values(self):
        self.assertEqual(self.app.geo_lookup_online("8.8.8.8"), {})
        with (
            patch.object(self.app, "IPAPI_ENABLE", True),
            patch.object(self.app, "geo_lookup_offline", return_value={"city": "Offline"}),
            patch.object(
                self.app, "geo_lookup_online", return_value={"city": "Online", "org": "ISP"}
            ),
        ):
            self.assertEqual(self.app.enrich_ip("8.8.8.8"), {"city": "Offline", "org": "ISP"})


class AsyncBehaviorTests(ApplicationFixture, unittest.IsolatedAsyncioTestCase):
    async def test_cooldown_count_expiry_and_independent_ips(self):
        with patch.object(self.app.time, "time", return_value=10000) as clock:
            self.assertEqual(await self.app._rl_allow("a"), (True, 0))
            self.assertEqual(await self.app._rl_allow("a"), (False, 1))
            self.assertEqual(await self.app._rl_allow("b"), (True, 0))
            clock.return_value += self.app.RL_COOLDOWN_S
            self.assertEqual(await self.app._rl_allow("a"), (True, 1))
            clock.return_value += self.app.RL_FORGET_S + 1
            await self.app._rl_allow("c")
            self.assertNotIn("a", self.app._rl_state)

    async def test_concurrent_connections_share_cooldown(self):
        results = await asyncio.gather(*(self.app._rl_allow("same-ip") for _ in range(20)))
        self.assertEqual(sum(allowed for allowed, _ in results), 1)
        self.assertEqual(results[-1], (False, 19))

    async def test_rdns_success_disabled_failure_and_timeout(self):
        with patch.object(self.app.socket, "gethostbyaddr", return_value=("host.invalid", [], [])):
            self.assertEqual(await self.app.reverse_dns("8.8.8.8"), "host.invalid")
        with patch.object(self.app, "RDNS_ENABLE", False):
            self.assertEqual(await self.app.reverse_dns("8.8.8.8"), "")
        with patch.object(self.app.socket, "gethostbyaddr", side_effect=socket.herror()):
            self.assertEqual(await self.app.reverse_dns("8.8.8.8"), "")

        async def stalled(*args):
            await asyncio.Future()

        with patch.object(self.app.asyncio, "to_thread", side_effect=stalled):
            self.assertEqual(await self.app.reverse_dns("8.8.8.8", timeout=0.001), "")

    async def test_email_configuration_and_delivery(self):
        smtp = Mock()
        smtp.__enter__ = Mock(return_value=smtp)
        smtp.__exit__ = Mock(return_value=False)
        with (
            patch.multiple(
                self.app,
                SMTP_SERVER="smtp.invalid",
                MAIL_FROM="watcher@example.invalid",
                MAIL_TO="operator@example.invalid",
                SMTP_USER="test-user",
                SMTP_PASS="test-secret",
            ),
            patch.object(self.app.smtplib, "SMTP", return_value=smtp) as factory,
        ):
            await self.app.send_email_async("Test title", "Test body")
            factory.assert_called_once_with("smtp.invalid", 587, timeout=10)
            smtp.starttls.assert_called_once()
            smtp.login.assert_called_once_with("test-user", "test-secret")
            message = smtp.send_message.call_args.args[0]
            self.assertEqual(message["Subject"], "Test title")
            self.assertEqual(message.get_content(), "Test body\n")
            with patch.object(self.app, "ENABLE_EMAIL", False):
                await self.app.send_email_async("ignored", "ignored")
            self.assertEqual(smtp.send_message.call_count, 1)

    async def test_push_request_and_disabled_channel(self):
        with (
            patch.object(self.app, "NTFY_TOPIC", "test-topic"),
            patch.object(self.app.urllib.request, "urlopen") as post,
        ):
            await self.app.send_push_async("x" * 300, "Test body ä")
            request = post.call_args.args[0]
            self.assertEqual(request.full_url, "https://ntfy.sh/test-topic")
            self.assertEqual(request.method, "POST")
            self.assertEqual(len(request.get_header("Title")), 250)
            self.assertEqual(request.data, "Test body ä".encode())
            with patch.object(self.app, "ENABLE_PUSH", False):
                await self.app.send_push_async("ignored", "ignored")
            self.assertEqual(post.call_count, 1)

    def connection(self, ip="8.8.8.8", payload=b"GET / HTTP/1.1\r\n\r\n"):
        reader = AsyncMock()
        reader.read.return_value = payload
        writer = Mock()
        writer.get_extra_info.side_effect = lambda name: (
            (ip, 12345) if name == "peername" else ("192.0.2.1", 5555)
        )
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        return reader, writer

    async def test_handler_closes_socket_and_notifies_both_channels(self):
        reader, writer = self.connection()
        with (
            patch.object(self.app, "reverse_dns", new=AsyncMock(return_value="host.invalid")),
            patch.object(self.app, "enrich_ip", return_value={"country_iso": "DE", "city": "Test"}),
            patch.object(self.app, "send_email_async", new=AsyncMock()) as mail,
            patch.object(self.app, "send_push_async", new=AsyncMock()) as push,
            patch.object(self.app, "BANNER", "hello"),
        ):
            await self.app.handle_client(reader, writer)
        reader.read.assert_awaited_once_with(self.app.PROBE_MAX_BYTES)
        writer.write.assert_called_once_with(b"hello")
        writer.close.assert_called_once()
        writer.wait_closed.assert_awaited_once()
        self.assertEqual(mail.await_args.args[0], "DE Test 8.8.8.8")
        self.assertIn("Detected: http", mail.await_args.args[1])
        self.assertIn("\nSource port: 12345\n", mail.await_args.args[1])
        self.assertIn("\nLocal destination port: 5555\n", mail.await_args.args[1])
        self.assertEqual(mail.await_args.args, push.await_args.args)

    async def test_ignored_source_never_enriches_or_notifies(self):
        reader, writer = self.connection(ip="::1")
        with (
            patch.object(self.app, "enrich_ip") as enrich,
            patch.object(self.app, "send_email_async", new=AsyncMock()) as mail,
            patch.object(self.app, "send_push_async", new=AsyncMock()) as push,
        ):
            await self.app.handle_client(reader, writer)
        writer.close.assert_called_once()
        enrich.assert_not_called()
        mail.assert_not_awaited()
        push.assert_not_awaited()

    async def test_mail_failure_does_not_prevent_push_and_probe_timeout_is_tolerated(self):
        reader, writer = self.connection()
        reader.read.side_effect = TimeoutError
        with (
            patch.object(self.app, "reverse_dns", new=AsyncMock(return_value="")),
            patch.object(self.app, "enrich_ip", return_value={}),
            patch.object(
                self.app, "send_email_async", new=AsyncMock(side_effect=smtplib.SMTPException)
            ),
            patch.object(self.app, "send_push_async", new=AsyncMock()) as push,
            self.assertLogs(level="WARNING"),
        ):
            await self.app.handle_client(reader, writer)
        writer.close.assert_called_once()
        push.assert_awaited_once()
        self.assertIn("BytesIn/Probe: 0", push.await_args.args[1])

    async def test_handler_suppresses_repeated_notifications(self):
        with (
            patch.object(self.app, "reverse_dns", new=AsyncMock(return_value="")),
            patch.object(self.app, "enrich_ip", return_value={}),
            patch.object(self.app, "send_email_async", new=AsyncMock()) as mail,
            patch.object(self.app, "send_push_async", new=AsyncMock()) as push,
        ):
            await self.app.handle_client(*self.connection())
            await self.app.handle_client(*self.connection())
        mail.assert_awaited_once()
        push.assert_awaited_once()
