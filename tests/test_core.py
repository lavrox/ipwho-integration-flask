"""The parts that don't need Flask: addresses and the real HTTP transport,
against a server on this machine."""

import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from ipwho_flask._core import Client, CountryRule, https_transport, public_ip

from .fake import FakeApi, reply


class Server:
    def __init__(self, handle):
        self.hits = []
        server = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                server.hits.append((self.path, dict(self.headers)))
                try:
                    handle(self)
                except OSError:
                    pass  # the client has gone

            def log_message(self, *args):
                pass

        self.http = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.http.daemon_threads = True
        self.url = f"http://127.0.0.1:{self.http.server_address[1]}"

    def __enter__(self):
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.http.shutdown()
        self.http.server_close()


def send(handler, status, body=b"", headers=()):
    handler.send_response(status)
    for name, value in headers:
        handler.send_header(name, value)
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class PublicIpTest(unittest.TestCase):
    def test_private_reserved_and_bad_addresses_are_refused(self):
        for value in (
            None, "", "garbage", "0.1.2.3", "10.0.0.1", "100.64.0.1", "127.0.0.1", "169.254.1.1",
            "172.16.0.1", "192.168.1.5", "192.0.0.1", "192.0.2.1", "198.18.0.1", "198.51.100.7",
            "203.0.113.9", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1", "fd00::1",
            "fe80::1%eth0", "ff02::1", "64:ff9b::5b00:1", "2001:db8::1", "::ffff:127.0.0.1",
            "::FFFF:a00:1", "0:0:0:0:0:ffff:192.168.0.1", "91.0.0.1, 91.0.0.2",
        ):
            self.assertIsNone(public_ip(value), value)

    def test_ports_brackets_zones_and_mapped_forms_are_removed(self):
        for value, expected in (
            (" 91.0.0.1 ", "91.0.0.1"),
            ("91.0.0.1:5555", "91.0.0.1"),
            ("::ffff:91.0.0.2", "91.0.0.2"),
            ("::FFFF:5b00:2", "91.0.0.2"),
            ("0:0:0:0:0:ffff:91.0.0.2", "91.0.0.2"),
            ("[2a02:8100::1]:443", "2a02:8100::1"),
            ("[2a02:8100::1]", "2a02:8100::1"),
            ("2a02:8100::1%en0", "2a02:8100::1"),
        ):
            self.assertEqual(public_ip(value), expected, value)


class TransportTest(unittest.TestCase):
    def test_a_redirect_is_not_followed(self):
        def handle(handler):
            send(handler, 302, headers=[("Location", "/elsewhere")])

        with Server(handle) as server:
            status, _ = https_transport(server.url + "/ip/91.0.0.1?get=a", {"X-API-Key": "test-key"}, 2)
        self.assertEqual(status, 302)
        self.assertEqual([path for path, _ in server.hits], ["/ip/91.0.0.1?get=a"])
        self.assertEqual(server.hits[0][1]["X-API-Key"], "test-key")

    def test_reads_a_reply(self):
        with Server(lambda handler: send(handler, 200, reply(200)[1])) as server:
            self.assertEqual(https_transport(server.url + "/ip/x?get=a", {}, 2), reply(200))

    def test_the_time_limit_covers_a_reply_that_drips_in(self):
        def handle(handler):
            handler.send_response(200)
            handler.send_header("Content-Length", "1000")
            handler.end_headers()
            for _ in range(20):  # each byte arrives well inside a socket timeout
                handler.wfile.write(b" ")
                handler.wfile.flush()
                time.sleep(0.1)

        with Server(handle) as server:
            client = Client(
                user_agent="test",
                api_key="test-key",
                timeout=0.3,
                on_error=lambda error: None,
                transport=lambda url, headers, timeout: https_transport(server.url + "/?a", headers, timeout),
            )
            started = time.monotonic()
            result = client.lookup("91.0.0.1")
            self.assertLess(time.monotonic() - started, 1.0)
        self.assertEqual(result.error, "timeout")


class ClientTest(unittest.TestCase):
    def test_threads_asking_together_share_one_call(self):
        def slow(n):
            time.sleep(0.1)
            return reply(200)

        api = FakeApi(slow)
        client = Client(user_agent="test", api_key="test-key", transport=api)
        results = []
        threads = [threading.Thread(target=lambda: results.append(client.lookup("91.0.0.1"))) for _ in range(20)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(api.calls), 1)
        self.assertEqual([result.country_code for result in results], ["DE"] * 20)

    def test_changing_the_data_of_one_answer_leaves_the_cache_alone(self):
        client = Client(user_agent="test", api_key="test-key", transport=FakeApi())
        client.lookup("91.0.0.1").data["geoLocation"]["countryCode"] = "XX"
        self.assertEqual(client.lookup("91.0.0.1").data["geoLocation"]["countryCode"], "DE")

    def test_a_key_a_header_cannot_carry_fails_at_start_without_being_quoted(self):
        for key in ("secret\nkey", "secret key", "secrét"):
            with self.assertRaises(ValueError) as caught:
                Client(user_agent="test", api_key=key)
            self.assertNotIn("secr", str(caught.exception))


class CountryListTest(unittest.TestCase):
    def test_a_one_shot_iterable_or_a_string_is_refused(self):
        for codes in ("DE", b"DE", map(str.upper, ["de"]), (code for code in ["DE"]), None):
            with self.assertRaisesRegex(TypeError, "list"):
                CountryRule("rule", codes, allow=False)
