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
from typing import Any, Callable, Dict, Optional, Tuple, Union
from urllib.parse import urlsplit

API_URL = "https://api.ipwho.org/ip/"
FIELDS = "geoLocation,timezone,currency,security"
REFUSAL_TEXT = "Sorry, this is not available in your country."

_MINUTE = 60.0
_DAY = 24 * 60 * _MINUTE
_MAX_TIMEOUT = 60
_MAX_BODY = 1_000_000
# A call that is stuck (a DNS server that never answers) keeps its thread after the
# request has given up on it, so only this many are allowed at once.
MAX_IN_FLIGHT = 100

# transport(url, headers, timeout) -> (status, body)
Transport = Callable[[str, Dict[str, str], float], Tuple[int, Union[bytes, str]]]
Countries = Union["list[str]", "tuple[str, ...]", "set[str]", "frozenset[str]"]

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


def public_ip(value: object) -> Optional[str]:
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


def _cache_key(ip: str) -> str:
    # IPv4 addresses are cached one by one. IPv6 addresses are cached by their
    # /64, the block one connection usually gets, so a visitor who changes
    # address inside it doesn't use up a lookup each time.
    if ":" not in ip:
        return ip
    return str(ipaddress.ip_network(ip + "/64", strict=False))


@dataclasses.dataclass(frozen=True)
class IPWho:
    """What is known about one visitor. Any field can be None."""

    ip: Optional[str] = None
    country_code: Optional[str] = None
    country: Optional[str] = None
    is_eu: Optional[bool] = None
    currency: Optional[str] = None
    timezone: Optional[str] = None
    is_vpn: Optional[bool] = None
    is_tor: Optional[bool] = None
    data: Optional[Dict[str, Any]] = None
    error: Optional[str] = None


def _info(ip: Optional[str], data: Optional[Dict[str, Any]] = None, error: Optional[str] = None) -> IPWho:
    def section(name: str) -> Dict[str, Any]:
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

    def __init__(self, message: str, code: str, status: Optional[int] = None) -> None:
        super().__init__(message)
        self.code = code
        self.status = status


def https_transport(url: str, headers: Dict[str, str], timeout: float) -> Tuple[int, bytes]:
    """GET `url` and return (status, body). Redirects are never followed."""
    parts = urlsplit(url)
    deadline = time.monotonic() + timeout
    connection_class = http.client.HTTPSConnection if parts.scheme == "https" else http.client.HTTPConnection
    connection = connection_class(parts.hostname or "", parts.port, timeout=timeout)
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

    def __init__(self, ip: str, entry: "_Entry") -> None:
        self.ip = ip
        self.entry = entry
        self.result: Optional[IPWho] = None
        self.done = threading.Event()
        self._callbacks: "list[Callable[[], object]]" = []
        self._lock = threading.Lock()

    def resolve(self, result: IPWho) -> None:
        with self._lock:
            self.result = result
            self.done.set()
            callbacks, self._callbacks = self._callbacks, []
        for callback in callbacks:
            try:
                callback()
            except Exception:  # one waiter that has gone away must not stop the rest
                pass

    def add_done_callback(self, callback: Callable[[], object]) -> None:
        with self._lock:
            if not self.done.is_set():
                self._callbacks.append(callback)
                return
        callback()


@dataclasses.dataclass
class _Entry:
    expires: float = 0.0
    known: Optional[IPWho] = None  # the last real answer
    result: Optional[IPWho] = None
    flight: Optional[_Flight] = None


def _number(name: str, value: object, ok: Callable[[float], bool], rule: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"ipwho: {name} must be {rule}")
    if not math.isfinite(value) or not ok(value):
        raise ValueError(f"ipwho: {name} must be {rule}")


class Client:
    """Looks up addresses, with a cache. Safe to share between threads."""

    def __init__(
        self,
        *,
        user_agent: str,
        api_key: Optional[str] = None,
        timeout: float = 1.5,
        cache_ttl: float = _DAY,
        max_entries: int = 10_000,
        on_error: Optional[Callable[[IPWhoError], object]] = None,
        transport: Optional[Transport] = None,
    ) -> None:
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
        self._on_error: Callable[[IPWhoError], object] = on_error or (lambda error: log.warning("%s", error))
        self._transport: Transport = transport or https_transport
        self._cache: "OrderedDict[str, _Entry]" = OrderedDict()
        self._lock = threading.Lock()
        self._paused_until = 0.0  # after a refusal that would only repeat
        self._paused_code: Optional[str] = None
        self._warned_no_public_ip = False
        self._in_flight = 0  # transport calls that have not returned
        self._next_full_report = 0.0

    # -- what the integrations call -------------------------------------------

    def lookup(self, ip: str) -> IPWho:
        """The answer for a public address. Blocks for at most `timeout`; never raises."""
        result, flight, owner = self.begin(ip)
        if flight is not None:
            if owner:
                self.run(flight)
            elif not flight.done.wait(self.timeout + 1):
                return self.for_request(flight.entry.known or _info(ip, error="timeout"), ip)
            result = flight.result
        assert result is not None
        return self.for_request(result, ip)

    def begin(self, ip: str) -> Tuple[Optional[IPWho], Optional[_Flight], bool]:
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
            if self._in_flight < MAX_IN_FLIGHT:
                self._in_flight += 1  # given back when the transport returns
                entry = _Entry(known=known)
                flight = entry.flight = _Flight(ip, entry)
                self._cache[key] = entry
                self._cache.move_to_end(key)
                if len(self._cache) > self.max_entries:
                    self._cache.popitem(last=False)
                return None, flight, True
            # Full: nothing is started or cached, so the next request tries again.
            report = now >= self._next_full_report
            if report:
                self._next_full_report = now + _MINUTE
        if report:
            self._report(
                "network_error", None, f"{MAX_IN_FLIGHT} lookups are still in progress, so no more are started"
            )
        return known or _info(ip, error="network_error"), None, False

    def run(self, flight: _Flight) -> None:
        """Makes the call for `flight` and hands the answer to everyone waiting."""
        result, ttl, answered = _info(flight.ip, error="network_error"), _MINUTE, False
        try:
            result, ttl, answered = self._ask(flight.ip)
        finally:
            entry = flight.entry
            with self._lock:
                if answered:
                    entry.known = result
                final = entry.result = entry.known or result
                entry.expires = time.monotonic() + ttl
                entry.flight = None
            flight.resolve(final)

    def for_request(self, result: IPWho, ip: str) -> IPWho:
        # Addresses in one IPv6 block share an answer, so put this visitor's own
        # on it. The data is copied so a change to it can't reach the cache.
        return dataclasses.replace(result, ip=ip, data=copy.deepcopy(result.data))

    def no_public_ip(self, forwarded: bool, hint: str) -> IPWho:
        # A forwarded request with no public address usually means a proxy setting
        # is wrong, and then no visitor's country is ever known.
        if forwarded and not self._warned_no_public_ip:
            self._warned_no_public_ip = True
            self._report("no_public_ip", None, f"no public address for a forwarded request. {hint}")
        return IPWho(error="no_public_ip")

    # -- the call ---------------------------------------------------------------

    def _report(self, code: str, status: Optional[int] = None, message: Optional[str] = None) -> None:
        if message is None:
            message = f"lookup failed ({code}{f', HTTP {status}' if status else ''})"
        try:
            self._on_error(IPWhoError(f"ipwho: {message}", code, status))
        except Exception:  # a broken logger must not break the request
            pass

    def _release(self) -> None:
        with self._lock:
            self._in_flight -= 1

    def _call(self, ip: str) -> Tuple[int, Dict[str, Any]]:
        """The transport, with a limit on the whole call: a socket timeout covers
        one read at a time, and none covers a slow DNS answer."""
        outcome: "list[Tuple[Any, Optional[BaseException]]]" = []
        done = threading.Event()
        url = f"{API_URL}{ip}?get={FIELDS}"

        def work() -> None:
            try:
                outcome.append((self._transport(url, dict(self._headers), self.timeout), None))
            except BaseException as error:
                outcome.append((None, error))
            finally:
                self._release()
                done.set()

        thread = threading.Thread(target=work, name="ipwho-lookup", daemon=True)
        try:
            thread.start()
        except BaseException:
            self._release()
            raise
        if not done.wait(self.timeout):
            raise TimeoutError("timed out")
        reply, failure = outcome[0]
        if failure is not None:
            raise failure
        status, raw = reply
        try:
            body = json.loads(raw)
        except (ValueError, TypeError, RecursionError):
            body = None
        return status, body if isinstance(body, dict) else {}

    def _ask(self, ip: str) -> Tuple[IPWho, float, bool]:
        """Returns (result, seconds to keep it, whether the API really answered)."""

        def fail(code: str, ttl: float, status: Optional[int] = None) -> Tuple[IPWho, float, bool]:
            self._report(code, status)
            return _info(ip, error=code), ttl, False

        failed = None
        try:
            status, body = self._call(ip)
        except BaseException as error:
            timed_out = isinstance(error, TimeoutError) or type(error).__name__ == "timeout"
            failed = "timeout" if timed_out else "network_error"
        if failed is not None:
            # Reported out here, after the except block: inside it, a handler that
            # logs the current exception would print the transport's, which can
            # carry the request headers and so the key.
            return fail(failed, _MINUTE)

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
            until = time.monotonic() + wait
            with self._lock:
                # A short pause arriving late must not cut a longer one.
                if until > self._paused_until:
                    self._paused_until, self._paused_code = until, code
            return fail(code, 0, status)
        return fail(code, _MINUTE, status)


class CountryRule:
    """A block list or an allow list, checked against a visitor's IPWho."""

    def __init__(
        self, name: str, codes: Countries, *, allow: bool, unknown: str = "allow", status: int = 403
    ) -> None:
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

    def refuses(self, info: IPWho) -> bool:
        if not info.country_code:
            return self.unknown == "block"
        return (info.country_code.upper() in self.countries) != self.allow
