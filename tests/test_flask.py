"""A real Flask app, with a stand-in for the API. No key, no network."""

import dataclasses
import importlib.util
import os
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from unittest import mock

from flask import Blueprint, Flask, g, jsonify, redirect, request
from werkzeug.middleware.proxy_fix import ProxyFix

from ipwho_flask import IPWho, IPWhoInfo, allow_countries, block_countries

from .fake import FakeApi, reply


def show():
    info = g.get("ipwho")
    return jsonify(dataclasses.asdict(info) if info else {})


def make_app(api, config=None, proxies=1, **hooks):
    app = Flask(__name__)
    app.config.update({"TESTING": True, "IPWHO_API_KEY": "test-key", **(config or {})})
    if proxies:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxies)
    IPWho(app, **{"transport": api, "on_error": lambda error: None, **hooks})

    def route(path, *guards):
        view = show
        for guard in reversed(guards):
            view = guard(view)
        app.add_url_rule(path, path, view)

    route("/")
    route("/health")
    route("/blocked", block_countries(["de"]))
    route("/legal", block_countries(["DE"], status=451))
    route("/other", block_countries(["FR"]))
    route("/custom", block_countries(["DE"], on_block=lambda: redirect("/sorry")))
    route("/eu", allow_countries(["DE", "FR"]))
    route("/au", allow_countries(("AU",)))
    route("/lenient", allow_countries(["AU"]), block_countries(["DE"]))
    route("/strict", block_countries(["DE"], unknown="block"))

    group = Blueprint("group", __name__)
    group.before_request(block_countries(["DE"]).check)
    group.add_url_rule("/page", "page", show)
    app.register_blueprint(group, url_prefix="/group")
    return app


@contextmanager
def site(api=None, config=None, proxies=1, **hooks):
    """A fresh app (and cache) behind one trusted proxy. Yields (api, get)."""
    api = api or FakeApi()
    app = make_app(api, config, proxies, **hooks)

    def get(ip=None, path="/", headers=()):
        headers = list(headers) + ([("X-Forwarded-For", ip)] if ip else [])
        return app.test_client().get(path, headers=headers)

    yield api, get


class LookupTest(unittest.TestCase):
    def test_sets_country_currency_time_zone_and_vpn_tor_flags(self):
        with site() as (api, get):
            info = get("91.0.0.1").get_json()
        expected = {
            "ip": "91.0.0.1", "country_code": "DE", "country": "Germany", "is_eu": True,
            "currency": "EUR", "timezone": "Europe/Berlin", "is_vpn": False, "is_tor": False,
            "error": None,
        }
        self.assertEqual({key: info[key] for key in expected}, expected)
        self.assertEqual(info["data"]["geoLocation"]["postal_Code"], "40211")  # the API's own key names
        self.assertNotIn("current_time", info["data"]["timezone"])

    def test_no_known_country_gives_none_not_in_the_eu(self):
        # The shape returned for 2606:4700:4700::1111 on 29 December 2026.
        data = {"currency": None, "geoLocation": {"countryCode": None, "country": None, "is_in_eu": True}}
        with site(FakeApi(lambda n: reply(200, {"success": True, "data": data}))) as (api, get):
            info = get("2606:4700:4700::1111").get_json()
        for field in ("country_code", "is_eu", "currency", "timezone", "is_vpn", "error"):
            self.assertIsNone(info[field], field)

    def test_sends_the_key_in_a_header_only(self):
        with site() as (api, get):
            get("91.0.0.1")
        url, headers, timeout = api.calls[0]
        self.assertEqual(url, "https://api.ipwho.org/ip/91.0.0.1?get=geoLocation,timezone,currency,security")
        self.assertEqual(headers["X-API-Key"], "test-key")
        self.assertEqual(headers["User-Agent"], "ipwho-flask/0.1.0")
        self.assertEqual(timeout, 1.5)

    def test_key_can_come_from_the_environment(self):
        api = FakeApi()
        with mock.patch.dict(os.environ, {"IPWHO_API_KEY": "from-env"}):
            app = Flask(__name__)
            IPWho(app, transport=api, get_ip=lambda: "91.0.0.1")
        app.test_client().get("/")
        self.assertEqual(api.calls[0][1]["X-API-Key"], "from-env")

    def test_one_lookup_for_repeat_and_simultaneous_requests(self):
        def slow(n):
            time.sleep(0.05)
            return reply(200)

        with site(FakeApi(slow)) as (api, get):
            with ThreadPoolExecutor(10) as pool:
                results = list(pool.map(get, ["91.0.0.1"] * 10))
            get("91.0.0.1")
        self.assertEqual(len(api.calls), 1)
        self.assertEqual([result.get_json()["country_code"] for result in results], ["DE"] * 10)

    def test_looks_an_address_up_again_when_the_cache_time_is_over(self):
        with site(config={"IPWHO_CACHE_TTL": 0.001}) as (api, get):
            get("91.0.0.1")
            time.sleep(0.01)
            get("91.0.0.1")
        self.assertEqual(len(api.calls), 2)

    def test_keeps_at_most_max_entries_addresses(self):
        with site(config={"IPWHO_MAX_ENTRIES": 1}) as (api, get):
            for ip in ("91.0.0.1", "91.0.0.2", "91.0.0.1"):
                get(ip)
        self.assertEqual(len(api.calls), 3)

    def test_private_local_and_reserved_addresses_are_not_sent(self):
        with site() as (api, get):
            for ip in (None, "10.0.0.1", "192.168.1.5", "::1", "fd00::1", "::ffff:127.0.0.1", "garbage",
                       "192.0.2.1", "198.51.100.7", "203.0.113.9", "2001:db8::1", "64:ff9b::5b00:1"):
                self.assertEqual(get(ip).get_json()["error"], "no_public_ip", ip)
        self.assertEqual(api.calls, [])

    def test_cleans_ports_and_mapped_forms_and_handles_ipv6(self):
        with site() as (api, get):
            self.assertEqual(get("91.0.0.1:5555").get_json()["ip"], "91.0.0.1")
            self.assertEqual(get("::ffff:91.0.0.2").get_json()["ip"], "91.0.0.2")
            self.assertEqual(get("[2a02:8100::1]:443").get_json()["ip"], "2a02:8100::1")

    def test_ipv6_addresses_in_one_64_share_a_lookup_each_keeping_its_own_ip(self):
        with site() as (api, get):
            self.assertEqual(get("2a02:8100:1:2::1").get_json()["ip"], "2a02:8100:1:2::1")
            second = get("2a02:8100:0001:0002:ffff:ffff:ffff:ffff").get_json()
            self.assertEqual(second["ip"], "2a02:8100:0001:0002:ffff:ffff:ffff:ffff")
            self.assertEqual(second["country_code"], "DE")
            self.assertEqual(len(api.calls), 1)
            get("2a02:8100:1:3::1")
            get("2a02:8100::1")
        self.assertEqual(len(api.calls), 3)

    def test_skip_makes_no_lookup(self):
        with site(skip=lambda: request.path == "/health") as (api, get):
            self.assertEqual(get("91.0.0.1", "/health").get_json()["error"], "skipped")
        self.assertEqual(api.calls, [])

    def test_a_host_header_cannot_get_a_blocked_visitor_skipped(self):
        with site(skip=lambda: request.path == "/favicon.ico") as (api, get):
            response = get("91.0.0.1", "/blocked", headers=[("Host", "x/favicon.ico?")])
        self.assertIn(response.status_code, (400, 403))  # Werkzeug may refuse the header itself

    def test_get_ip_replaces_the_remote_address(self):
        with site(get_ip=lambda: request.headers.get("CF-Connecting-IP")) as (api, get):
            info = get(headers=[("CF-Connecting-IP", "91.0.0.9")]).get_json()
        self.assertEqual(info["ip"], "91.0.0.9")

    def test_the_app_factory_form_and_two_apps(self):
        api = FakeApi()
        extension = IPWho(transport=api, get_ip=lambda: "91.0.0.1")
        for _ in range(2):
            app = Flask(__name__)
            app.config["IPWHO_API_KEY"] = "test-key"
            extension.init_app(app)
            app.add_url_rule("/", "show", show)
            self.assertEqual(app.test_client().get("/").get_json()["country_code"], "DE")
        self.assertEqual(len(api.calls), 2)
        with self.assertRaisesRegex(RuntimeError, "already"):
            extension.init_app(app)

    def test_an_answer_does_not_carry_over_to_the_next_request(self):
        app = make_app(FakeApi())
        with app.app_context():  # one `g` for both requests
            client = app.test_client()
            client.get("/", headers={"X-Forwarded-For": "91.0.0.1"})
            self.assertEqual(client.get("/").get_json()["error"], "no_public_ip")


class ProxyTest(unittest.TestCase):
    def test_a_visitor_cannot_pick_their_address_past_the_trusted_proxy(self):
        with site() as (api, get):
            self.assertEqual(get("8.8.4.4, 91.0.0.1").get_json()["ip"], "91.0.0.1")

    def test_the_header_is_ignored_without_proxyfix(self):
        with site(proxies=0) as (api, get):
            self.assertEqual(get("91.0.0.1").get_json()["error"], "no_public_ip")  # remote_addr is 127.0.0.1
        self.assertEqual(api.calls, [])

    def test_warns_once_when_a_forwarded_request_has_no_public_address(self):
        seen = []
        with site(on_error=seen.append) as (api, get):
            get()
            self.assertEqual(seen, [])  # local development: nothing forwarded, nothing to say
            get("10.0.0.1")
            get("10.0.0.2")
        self.assertEqual(len(seen), 1)
        self.assertIn("ProxyFix", str(seen[0]))


class FailureTest(unittest.TestCase):
    def test_failures_never_fail_the_request_and_say_why(self):
        def raise_oserror(n):
            raise ConnectionRefusedError("refused")

        cases = [
            ("not_found", lambda n: reply(404, {"success": False, "message": "Reserved range/Invalid IP address"})),
            ("http_404", lambda n: reply(404, b"<html>not found</html>")),
            ("invalid_api_key", lambda n: reply(401, {"error": "invalid_api_key"})),
            ("missing_entitlement", lambda n: reply(403, {"error": "missing_entitlement"})),
            ("rate_limit_exceeded", lambda n: reply(429, {"error": "rate_limit_exceeded"})),
            ("runtime_unavailable", lambda n: reply(503, {"error": "runtime_unavailable"})),
            ("http_500", lambda n: reply(500, {"success": False, "message": "lookup error"})),
            ("http_302", lambda n: reply(302, b"")),
            ("bad_response", lambda n: reply(200, b"<html>")),
            ("network_error", raise_oserror),
        ]
        for code, answer in cases:
            with self.subTest(code=code), site(FakeApi(answer)) as (api, get):
                response = get("91.0.0.1")
                self.assertEqual(response.status_code, 200)
                info = response.get_json()
                self.assertEqual(info["error"], code)
                self.assertIsNone(info["country_code"])
                self.assertIsNone(info["data"])

    def test_a_404_that_is_not_from_the_api_is_reported(self):
        seen = []
        api = FakeApi(lambda n: reply(404, b"<html>not found</html>"))
        with site(api, on_error=lambda error: seen.append(error.code)) as (api, get):
            get("91.0.0.1")
        self.assertEqual(seen, ["http_404"])

    def test_a_slow_api_is_given_up_on_after_timeout(self):
        def slow(n):
            time.sleep(1)
            return reply(200)

        with site(FakeApi(slow), config={"IPWHO_TIMEOUT": 0.02}) as (api, get):
            started = time.monotonic()
            self.assertEqual(get("91.0.0.1").get_json()["error"], "timeout")
            self.assertLess(time.monotonic() - started, 0.5)

    def test_after_a_refusal_it_stops_calling_for_a_while(self):
        for status, code in ((401, "invalid_api_key"), (403, "missing_entitlement"), (429, "rate_limit_exceeded")):
            with self.subTest(status=status), site(FakeApi(lambda n: reply(status, {"error": code}))) as (api, get):
                get("91.0.0.1")
                self.assertEqual(get("91.0.0.2").get_json()["error"], code)
                self.assertEqual(len(api.calls), 1)

    def test_after_a_burst_limit_it_calls_again_about_a_second_later(self):
        api = FakeApi(lambda n: reply(429, {"error": "burst_limit_exceeded"}) if n == 1 else reply(200))
        with site(api) as (api, get):
            get("91.0.0.1")
            time.sleep(1.1)
            self.assertEqual(get("91.0.0.1").get_json()["country_code"], "DE")

    def test_a_known_country_is_kept_when_a_later_lookup_fails_or_is_refused(self):
        for status in (500, 429):
            api = FakeApi(lambda n: reply(200) if n == 1 else reply(status, {"error": "rate_limit_exceeded"}))
            with self.subTest(status=status), site(api, config={"IPWHO_CACHE_TTL": 0.001}) as (api, get):
                for _ in range(3):
                    self.assertEqual(get("91.0.0.1", "/blocked").status_code, 403)
                    time.sleep(0.01)

    def test_errors_and_logs_never_contain_the_key(self):
        def leak(n):
            raise ValueError("bad header: secret-key-123")

        with self.assertLogs("ipwho_flask", "WARNING") as logs:
            for api in (FakeApi(leak), FakeApi(lambda n: reply(401, {"error": "bad key secret-key-123"}))):
                with site(api, config={"IPWHO_API_KEY": "secret-key-123"}, on_error=None) as (api, get):
                    get("91.0.0.1")
        self.assertEqual(len(logs.output), 2)
        self.assertNotIn("secret-key-123", "".join(logs.output))

    def test_a_throwing_on_error_does_not_fail_the_request(self):
        def broken(error):
            raise RuntimeError("logger down")

        with site(FakeApi(lambda n: reply(500, {})), on_error=broken) as (api, get):
            self.assertEqual(get("91.0.0.1").status_code, 200)


class CountryRuleTest(unittest.TestCase):
    def test_block_countries_refuses_a_listed_country_and_lets_others_through(self):
        with site() as (api, get):
            blocked = get("91.0.0.1", "/blocked")
            self.assertEqual(blocked.status_code, 403)
            self.assertEqual(blocked.headers["Cache-Control"], "private, no-store")
            self.assertEqual(blocked.text, "Sorry, this is not available in your country.")
            self.assertEqual(get("91.0.0.1", "/legal").status_code, 451)
            self.assertEqual(get("91.0.0.1", "/other").status_code, 200)
            self.assertEqual(get("91.0.0.1", "/group/page").status_code, 403)
            custom = get("91.0.0.1", "/custom")
            self.assertEqual((custom.status_code, custom.headers["Location"]), (302, "/sorry"))
            self.assertEqual(custom.headers["Cache-Control"], "private, no-store")

    def test_allow_countries_lets_through_only_the_listed_countries(self):
        with site() as (api, get):
            self.assertEqual(get("91.0.0.1", "/eu").status_code, 200)
            self.assertEqual(get("91.0.0.1", "/au").status_code, 403)

    def test_an_unknown_country_is_let_through_unless_unknown_is_block(self):
        with site(FakeApi(lambda n: reply(500, {}))) as (api, get):
            self.assertEqual(get("91.0.0.1", "/lenient").status_code, 200)
            self.assertEqual(get("91.0.0.1", "/strict").status_code, 403)

    def test_app_wide_rules_from_config(self):
        with site(config={"IPWHO_BLOCK_COUNTRIES": ["de"]}) as (api, get):
            response = get("91.0.0.1")
            self.assertEqual(response.status_code, 403)
            self.assertEqual(response.headers["Cache-Control"], "private, no-store")
        with site(config={"IPWHO_ALLOW_COUNTRIES": ["DE"]}) as (api, get):
            self.assertEqual(get("91.0.0.1").status_code, 200)
            self.assertEqual(get().status_code, 200)  # unknown is let through
        with site(config={"IPWHO_ALLOW_COUNTRIES": ["AU"], "IPWHO_BLOCK_STATUS": 451}) as (api, get):
            self.assertEqual(get("91.0.0.1").status_code, 451)
        with site(config={"IPWHO_ALLOW_COUNTRIES": ["DE"], "IPWHO_UNKNOWN": "block"}) as (api, get):
            self.assertEqual(get().status_code, 403)
        with site(config={"IPWHO_BLOCK_COUNTRIES": ["DE"]}, on_block=lambda: ("no", 410)) as (api, get):
            self.assertEqual(get("91.0.0.1").status_code, 410)

    def test_a_country_rule_without_the_extension_is_an_error_not_a_silent_pass(self):
        app = Flask(__name__)
        app.add_url_rule("/", "show", block_countries(["DE"])(show))
        with self.assertLogs(app.logger, "ERROR") as logs:
            self.assertEqual(app.test_client().get("/").status_code, 500)
        self.assertIn("set up IPWho(app)", "".join(logs.output))

    @unittest.skipUnless(importlib.util.find_spec("asgiref"), "needs flask[async]")
    def test_async_views_and_hooks(self):
        async def never():
            return False

        app = Flask(__name__)
        app.config["IPWHO_API_KEY"] = "test-key"
        IPWho(app, transport=FakeApi(), skip=never, get_ip=lambda: "91.0.0.1")

        async def view():
            return g.ipwho.country_code

        app.add_url_rule("/in", "in", view)
        app.add_url_rule("/out", "out", block_countries(["DE"])(view))
        client = app.test_client()
        self.assertEqual(client.get("/in").text, "DE")  # an async skip that says no skips nothing
        self.assertEqual(client.get("/out").status_code, 403)


class SetupTest(unittest.TestCase):
    def assert_setup_fails(self, message, config=None, **hooks):
        with self.assertRaisesRegex((TypeError, ValueError), message):
            app = Flask(__name__)
            app.config.update({"IPWHO_API_KEY": "test-key", **(config or {})})
            IPWho(app, **hooks)

    def test_missing_key(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("IPWHO_API_KEY", None)
            self.assert_setup_fails("IPWHO_API_KEY", {"IPWHO_API_KEY": None})
        self.assert_setup_fails("IPWHO_API_KEY", {"IPWHO_API_KEY": "  "})

    def test_values_of_the_wrong_type_or_range(self):
        for key, value in (
            ("IPWHO_TIMEOUT", "1.5"), ("IPWHO_TIMEOUT", 0), ("IPWHO_TIMEOUT", 1500),
            ("IPWHO_CACHE_TTL", "50"), ("IPWHO_CACHE_TTL", -1), ("IPWHO_MAX_ENTRIES", 0),
            ("IPWHO_MAX_ENTRIES", 1.5), ("IPWHO_API_KEY", 5),
        ):
            with self.subTest(key=key, value=value):
                self.assert_setup_fails("ipwho", {key: value})
        for name in ("get_ip", "skip", "on_block", "on_error", "transport"):
            with self.subTest(name=name):
                self.assert_setup_fails(name, **{name: "x"})

    def test_a_misspelt_config_key(self):
        self.assert_setup_fails("IPWHO_BLOCKED_COUNTRIES", {"IPWHO_BLOCKED_COUNTRIES": ["DE"]})

    def test_bad_app_wide_rules(self):
        for key, value, message in (
            ("IPWHO_BLOCK_COUNTRIES", "DE", "list"), ("IPWHO_BLOCK_COUNTRIES", ["UK"], "GB"),
            ("IPWHO_ALLOW_COUNTRIES", [], "empty"), ("IPWHO_UNKNOWN", "deny", "unknown"),
            ("IPWHO_BLOCK_STATUS", 200, "status"),
        ):
            with self.subTest(key=key, value=value):
                self.assert_setup_fails(message, {key: value})

    def test_bad_decorator_arguments(self):
        for call, message in (
            (lambda: block_countries("DE"), "list"),
            (lambda: block_countries(["Germany"]), "two-letter"),
            (lambda: block_countries(["UK"]), "GB"),
            (lambda: block_countries(["eu"]), "not a country"),
            (lambda: allow_countries([]), "empty"),
            (lambda: block_countries(["DE"], unknown="deny"), "unknown"),
            (lambda: block_countries(["DE"], status="403"), "status"),
            (lambda: block_countries(["DE"], on_block="x"), "on_block"),
        ):
            with self.assertRaisesRegex((TypeError, ValueError), message):
                call()
        block_countries("".split(","))  # an empty setting from the environment blocks nothing
        self.assertIsNone(IPWhoInfo().country_code)
