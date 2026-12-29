"""The framework-free part: address cleaning, the API call, the cache and the
country rules. Standard library only.

API reference: https://www.ipwho.org/docs
"""

import copy
import dataclasses
import http.client
import inspect
import ipaddress
import json
import logging
import math
import os
import re
import threading
import time
from collections import OrderedDict
from urllib.parse import urlsplit

API_URL = "https://api.ipwho.org/ip/"
FIELDS = "geoLocation,timezone,currency,security"
REFUSAL_TEXT = "Sorry, this is not available in your country."

_MINUTE = 60
_DAY = 24 * 60 * _MINUTE
_MAX_TIMEOUT = 60
_MAX_BODY = 1_000_000

log = logging.getLogger(__name__)

# Private, local and reserved ranges have no location, and asking about them
# still uses a lookup, so these are not sent.
_NOT_PUBLIC = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
        "172.16.0.0/12", "192.168.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
        "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4",
        "::/128", "::1/128", "64:ff9b::/96", "2001:db8::/32", "fc00::/7", "fe80::/10",
        "ff00::/8",
    )
)


def public_ip(value):
    """Returns a public IP address in plain form, or None."""
    if not isinstance(value, str):
        return None
    ip = value.strip()
    # Some load balancers add a port: 1.2.3.4:5555 or [2001:db8::1]:5555.
    match = re.fullmatch(r"\[(.*)\](?::\d+)?", ip) or re.fullmatch(r"([\d.]+):\d+", ip)
    if match:
        ip = match.group(1)
    ip = ip.split("%", 1)[0]  # zone ID
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:  # ::ffff:1.2.3.4, however it is written
        address, ip = mapped, str(mapped)
    if any(address in network for network in _NOT_PUBLIC):
        return None
    return ip


def _cache_key(ip):
    # IPv4 addresses are cached one by one. IPv6 addresses are cached by their
    # /64, the block one connection usually gets, so a visitor who changes
    # address inside it doesn't use up a lookup each time.
    if ":" not in ip:
        return ip
    return str(ipaddress.ip_network(ip + "/64", strict=False))


@dataclasses.dataclass(frozen=True)
class IPWho:
    """What is known about one visitor. Any field can be None."""

    ip: "str | None" = None
    country_code: "str | None" = None
    country: "str | None" = None
    is_eu: "bool | None" = None
    currency: "str | None" = None
    timezone: "str | None" = None
    is_vpn: "bool | None" = None
    is_tor: "bool | None" = None
    data: "dict | None" = None
    error: "str | None" = None


def _info(ip, data=None, error=None):
    def section(name):
        value = data.get(name) if data else None
        return value if isinstance(value, dict) else {}

    geo, security = section("geoLocation"), section("security")
    country_code = geo.get("countryCode") or None
    if not isinstance(country_code, str):
        country_code = None
    return IPWho(
        ip=ip,
        country_code=country_code,
        country=geo.get("country"),
        # With no country the API can still say is_in_eu: true, so it is not trusted.
        is_eu=geo.get("is_in_eu") if country_code else None,
        currency=section("currency").get("code"),
        timezone=section("timezone").get("time_zone"),
        is_vpn=security.get("isVpn"),
        is_tor=security.get("isTor"),
        data=data,
        error=error,
    )


class IPWhoError(Exception):
    """A failed lookup, as passed to on_error. Never raised into a request."""

    def __init__(self, message, code, status=None):
        super().__init__(message)
        self.code = code
        self.status = status


def https_transport(url, headers, timeout):
    """GET `url` and return (status, body). Redirects are never followed."""
    parts = urlsplit(url)
    deadline = time.monotonic() + timeout
    connection_class = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    connection = connection_class(parts.hostname, parts.port, timeout=timeout)
    try:
        connection.request("GET", f"{parts.path}?{parts.query}", headers=headers)
        # The response holds the socket, so it has to be closed as well.
        with connection.getresponse() as response:
            chunks, size = [], 0
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError("timed out")
                chunk = response.read1(65536)
                if not chunk:
                    break
                size += len(chunk)
                if size > _MAX_BODY:
                    raise ValueError("reply too large")
                chunks.append(chunk)
            return response.status, b"".join(chunks)
    finally:
        connection.close()


class _Flight:
    """One lookup in progress, shared by the requests that are waiting for it."""

    def __init__(self, ip, entry):
        self.ip = ip
        self.entry = entry
        self.result = None
        self.done = threading.Event()
        self._callbacks = []
        self._lock = threading.Lock()

    def resolve(self, result):
        with self._lock:
            self.result = result
            self.done.set()
            callbacks, self._callbacks = self._callbacks, []
        for callback in callbacks:
            try:
                callback()
            except Exception:  # one waiter that has gone away must not stop the rest
                pass

    def add_done_callback(self, callback):
        with self._lock:
            if not self.done.is_set():
                self._callbacks.append(callback)
                return
        callback()


@dataclasses.dataclass
class _Entry:
    expires: float = 0.0
    known: "IPWho | None" = None  # the last real answer
    result: "IPWho | None" = None
    flight: "_Flight | None" = None


def _number(name, value, ok, rule):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"ipwho: {name} must be {rule}")
    if not math.isfinite(value) or not ok(value):
        raise ValueError(f"ipwho: {name} must be {rule}")


class Client:
    """Looks up addresses, with a cache. Safe to share between threads."""

    def __init__(
        self,
        *,
        user_agent,
        api_key=None,
        timeout=1.5,
        cache_ttl=_DAY,
        max_entries=10_000,
        on_error=None,
        transport=None,
    ):
        if api_key is None:
            api_key = os.environ.get("IPWHO_API_KEY", "")
        if not isinstance(api_key, str):
            raise TypeError("ipwho: api_key must be a string")
        api_key = api_key.strip()
        if not api_key:
            raise ValueError(
                "ipwho: set IPWHO_API_KEY or the api_key setting. Free key: https://www.ipwho.org/free-plan"
            )
        # Checked here, because http.client would quote a bad value in its error.
        if not re.fullmatch(r"[!-~]+", api_key):
            raise ValueError("ipwho: api_key has spaces or other characters that a header can't carry")
        _number("timeout", timeout, lambda v: 0 < v <= _MAX_TIMEOUT, "seconds, more than 0 and at most 60")
        _number("cache_ttl", cache_ttl, lambda v: v >= 0, "a number of seconds, 0 or more")
        if isinstance(max_entries, bool) or not isinstance(max_entries, int):
            raise TypeError("ipwho: max_entries must be a whole number of at least 1")
        if max_entries < 1:
            raise ValueError("ipwho: max_entries must be a whole number of at least 1")
        for name, value in (("on_error", on_error), ("transport", transport)):
            if value is not None and (not callable(value) or inspect.iscoroutinefunction(value)):
                raise TypeError(f"ipwho: {name} must be a plain function")

        self._headers = {"X-API-Key": api_key, "User-Agent": user_agent}
        self.timeout = timeout
        self.cache_ttl = cache_ttl
        self.max_entries = max_entries
        self._on_error = on_error or (lambda error: log.warning("%s", error))
        self._transport = transport or https_transport
        self._cache = OrderedDict()
        self._lock = threading.Lock()
        self._paused_until = 0.0  # after a refusal that would only repeat
        self._paused_code = None
        self._warned_no_public_ip = False

    # -- what the integrations call -------------------------------------------

    def lookup(self, ip):
        """The answer for a public address. Blocks for at most `timeout`; never raises."""
        result, flight, owner = self.begin(ip)
        if flight is not None:
            if owner:
                self.run(flight)
            elif not flight.done.wait(self.timeout + 1):
                return self.for_request(flight.entry.known or _info(ip, error="timeout"), ip)
            result = flight.result
        return self.for_request(result, ip)

    def begin(self, ip):
        """Returns (result, None, False) when no call is needed. Otherwise
        (None, flight, owner), and the owner must call run(flight)."""
        key = _cache_key(ip)
        with self._lock:
            entry = self._cache.get(key)
            if entry is not None and entry.flight is not None:
                return None, entry.flight, False
            now = time.monotonic()
            if entry is not None and entry.expires > now:
                return entry.result, None, False
            # The last real answer. It is used when a new lookup can't be made, so
            # a failure doesn't turn a known country into an unknown one.
            known = entry.known if entry is not None else None
            if self._paused_until > now:
                return known or _info(ip, error=self._paused_code), None, False
            entry = _Entry(known=known)
            entry.flight = _Flight(ip, entry)
            self._cache[key] = entry
            self._cache.move_to_end(key)
            if len(self._cache) > self.max_entries:
                self._cache.popitem(last=False)
            return None, entry.flight, True

    def run(self, flight):
        """Makes the call for `flight` and hands the answer to everyone waiting."""
        result, ttl, answered = _info(flight.ip, error="network_error"), _MINUTE, False
        try:
            result, ttl, answered = self._ask(flight.ip)
        finally:
            entry = flight.entry
            with self._lock:
                if answered:
                    entry.known = result
                entry.result = entry.known or result
                entry.expires = time.monotonic() + ttl
                entry.flight = None
            flight.resolve(entry.result)

    def for_request(self, result, ip):
        # Addresses in one IPv6 block share an answer, so put this visitor's own
        # on it. The data is copied so a change to it can't reach the cache.
        return dataclasses.replace(result, ip=ip, data=copy.deepcopy(result.data))

    def no_public_ip(self, forwarded, hint):
        # A forwarded request with no public address usually means a proxy setting
        # is wrong, and then no visitor's country is ever known.
        if forwarded and not self._warned_no_public_ip:
            self._warned_no_public_ip = True
            self._report("no_public_ip", None, f"no public address for a forwarded request. {hint}")
        return IPWho(error="no_public_ip")

    # -- the call ---------------------------------------------------------------

    def _report(self, code, status=None, message=None):
        if message is None:
            message = f"lookup failed ({code}{f', HTTP {status}' if status else ''})"
        try:
            self._on_error(IPWhoError(f"ipwho: {message}", code, status))
        except Exception:  # a broken logger must not break the request
            pass

    def _call(self, ip):
        """The transport, with a limit on the whole call: a socket timeout covers
        one read at a time, and none covers a slow DNS answer."""
        outcome = []
        done = threading.Event()
        url = f"{API_URL}{ip}?get={FIELDS}"

        def work():
            try:
                outcome.append((self._transport(url, dict(self._headers), self.timeout), None))
            except BaseException as error:
                outcome.append((None, error))
            finally:
                done.set()

        threading.Thread(target=work, name="ipwho-lookup", daemon=True).start()
        if not done.wait(self.timeout):
            raise TimeoutError("timed out")
        reply, error = outcome[0]
        if error is not None:
            raise error
        status, raw = reply
        try:
            body = json.loads(raw)
        except (ValueError, TypeError, RecursionError):
            body = None
        return status, body if isinstance(body, dict) else {}

    def _ask(self, ip):
        """Returns (result, seconds to keep it, whether the API really answered)."""

        def fail(code, ttl, status=None):
            self._report(code, status)
            return _info(ip, error=code), ttl, False

        try:
            status, body = self._call(ip)
        except BaseException as error:
            # The error object is not passed on: it could carry request details.
            if not isinstance(error, Exception):
                return fail("network_error", _MINUTE)
            timed_out = isinstance(error, TimeoutError) or type(error).__name__ == "timeout"
            return fail("timeout" if timed_out else "network_error", _MINUTE)

        data = body.get("data")
        if status == 200 and body.get("success") is True and isinstance(data, dict):
            # current_time is the time of the lookup; kept in a cache it would be wrong.
            if isinstance(data.get("timezone"), dict):
                data["timezone"].pop("current_time", None)
            return _info(ip, data), self.cache_ttl, True
        # Only the API's own "no such address" reply counts. Any other 404 (a proxy
        # or routing fault) is a failure that is tried again.
        if status == 404 and body.get("success") is False:
            return _info(ip, error="not_found"), self.cache_ttl, True

        code = body.get("error")
        # Only something that looks like an error code is repeated into logs.
        if not (isinstance(code, str) and re.fullmatch(r"[a-z0-9_]{1,64}", code)):
            code = "bad_response" if status == 200 else f"http_{status}"
        if status in (401, 403, 429):
            wait = 1 if code == "burst_limit_exceeded" else _MINUTE
            with self._lock:
                self._paused_until = time.monotonic() + wait
                self._paused_code = code
            return fail(code, 0, status)
        return fail(code, _MINUTE, status)


class CountryRule:
    """A block list or an allow list, checked against a visitor's IPWho."""

    def __init__(self, name, codes, *, allow, unknown="allow", status=403):
        # Not any iterable: a generator or map() in a setting is used up the first
        # time it is read, and the next reading would block nothing.
        if not isinstance(codes, (list, tuple, set, frozenset)):
            raise TypeError(f"{name}: pass a list of two-letter country codes")
        countries = set()
        for value in codes:
            if not isinstance(value, str):
                raise TypeError(f"{name}: {value!r} is not a two-letter country code")
            code = value.strip()
            if not code:
                continue
            if code.upper() == "UK":
                raise ValueError(f'{name}: use "GB" for the United Kingdom')
            if code.upper() == "EU":
                raise ValueError(f'{name}: "EU" is not a country. List each one, or check is_eu')
            if not re.fullmatch(r"[A-Za-z]{2}", code):
                raise ValueError(f"{name}: {value!r} is not a two-letter country code")
            countries.add(code.upper())
        if allow and not countries:
            raise ValueError(f"{name}: the list is empty, which would block every country")
        if unknown not in ("allow", "block"):
            raise ValueError(f'{name}: unknown must be "allow" or "block"')
        if isinstance(status, bool) or not isinstance(status, int):
            raise TypeError(f"{name}: status must be a whole number from 400 to 599")
        if not 400 <= status <= 599:
            raise ValueError(f"{name}: status must be a whole number from 400 to 599")
        self.name = name
        self.countries = frozenset(countries)
        self.allow = allow
        self.unknown = unknown
        self.status = status

    def refuses(self, info):
        if not info.country_code:
            return self.unknown == "block"
        return (info.country_code.upper() in self.countries) != self.allow
