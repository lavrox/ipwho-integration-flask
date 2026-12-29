"""The Flask extension, which sets `g.ipwho`, and the country rules."""

from functools import wraps
from typing import Any, Awaitable, Callable, Optional, TypeVar, Union, cast

from flask import Flask, Response, current_app, g, make_response, request
from flask.typing import ResponseReturnValue

from ._core import REFUSAL_TEXT, Client, Countries, CountryRule, IPWhoError, Transport, public_ip
from ._core import IPWho as IPWhoInfo
from ._version import __version__

_View = TypeVar("_View", bound=Callable[..., Any])
_OnBlock = Callable[[], Union[ResponseReturnValue, Awaitable[ResponseReturnValue]]]
_GetIp = Callable[[], Union[Optional[str], Awaitable[Optional[str]]]]
_Skip = Callable[[], Union[bool, Awaitable[bool]]]

_CLIENT_CONFIG = {
    "IPWHO_API_KEY": "api_key",
    "IPWHO_TIMEOUT": "timeout",
    "IPWHO_CACHE_TTL": "cache_ttl",
    "IPWHO_MAX_ENTRIES": "max_entries",
}
_RULE_CONFIG = ("IPWHO_BLOCK_COUNTRIES", "IPWHO_ALLOW_COUNTRIES", "IPWHO_UNKNOWN", "IPWHO_BLOCK_STATUS")
# The answer is also kept here: `g` can outlive one request, the environ can't.
_ENVIRON_KEY = "ipwho.info"


def _refusal(rule: CountryRule, on_block: Optional[_OnBlock]) -> Response:
    response: Response
    if on_block is None:
        response = current_app.response_class(REFUSAL_TEXT, status=rule.status, mimetype="text/plain")
    else:
        response = make_response(current_app.ensure_sync(on_block)())
    response.headers.setdefault("Cache-Control", "private, no-store")
    return response


class CountryGuard:
    """A country rule. Use it above a view, or give `check` to before_request."""

    def __init__(self, rule: CountryRule, on_block: Optional[_OnBlock]) -> None:
        if on_block is not None and not callable(on_block):
            raise TypeError(f"{rule.name}: on_block must be a function")
        self.rule = rule
        self.on_block = on_block

    def check(self) -> Optional[Response]:
        """Returns the refusal, or None to let the request through."""
        info = request.environ.get(_ENVIRON_KEY)
        if info is None:
            raise RuntimeError(
                f"{self.rule.name}: set up IPWho(app). A before_request that uses a rule must run after it."
            )
        if self.rule.refuses(info):
            return _refusal(self.rule, self.on_block)
        return None

    def __call__(self, view: _View) -> _View:
        @wraps(view)
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            refused = self.check()
            if refused is not None:
                return refused
            return current_app.ensure_sync(view)(*args, **kwargs)

        return cast(_View, wrapper)


def block_countries(
    codes: Countries, *, unknown: str = "allow", status: int = 403, on_block: Optional[_OnBlock] = None
) -> CountryGuard:
    """Refuses visitors from the listed countries."""
    return CountryGuard(
        CountryRule("block_countries", codes, allow=False, unknown=unknown, status=status), on_block
    )


def allow_countries(
    codes: Countries, *, unknown: str = "allow", status: int = 403, on_block: Optional[_OnBlock] = None
) -> CountryGuard:
    """Lets through only visitors from the listed countries (see `unknown`)."""
    return CountryGuard(
        CountryRule("allow_countries", codes, allow=True, unknown=unknown, status=status), on_block
    )


class IPWho:
    """Looks up the visitor's IP address before each request and sets `g.ipwho`.
    It never fails the request: if there is no answer, the fields are None and
    `error` says why.

        ipwho = IPWho(app)          # or ipwho = IPWho(), then ipwho.init_app(app)
    """

    def __init__(
        self,
        app: Optional[Flask] = None,
        *,
        get_ip: Optional[_GetIp] = None,
        skip: Optional[_Skip] = None,
        on_block: Optional[_OnBlock] = None,
        on_error: Optional[Callable[[IPWhoError], object]] = None,
        transport: Optional[Transport] = None,
    ) -> None:
        for name, value in (("get_ip", get_ip), ("skip", skip), ("on_block", on_block)):
            if value is not None and not callable(value):
                raise TypeError(f"ipwho: {name} must be a function")
        self.get_ip = get_ip
        self.skip = skip
        self.on_block = on_block
        self.on_error = on_error
        self.transport = transport
        if app is not None:
            self.init_app(app)

    def init_app(self, app: Flask) -> None:
        if "ipwho" in app.extensions:
            raise RuntimeError("ipwho: this app already has IPWho")
        # A misspelt rule must not quietly let everyone through.
        unknown_keys = sorted(
            key for key in app.config
            if key.startswith("IPWHO_") and key not in _CLIENT_CONFIG and key not in _RULE_CONFIG
        )
        if unknown_keys:
            raise ValueError(f"ipwho: unknown config keys: {', '.join(unknown_keys)}")
        client = Client(
            user_agent=f"ipwho-flask/{__version__}",
            on_error=self.on_error,
            transport=self.transport,
            **{argument: app.config[key] for key, argument in _CLIENT_CONFIG.items() if key in app.config},
        )
        # App-wide country rules.
        unknown = app.config.get("IPWHO_UNKNOWN", "allow")
        status = app.config.get("IPWHO_BLOCK_STATUS", 403)
        CountryRule("IPWHO_UNKNOWN/IPWHO_BLOCK_STATUS", [], allow=False, unknown=unknown, status=status)
        guards = [
            CountryGuard(CountryRule(key, app.config[key], allow=allow, unknown=unknown, status=status), self.on_block)
            for key, allow in (("IPWHO_BLOCK_COUNTRIES", False), ("IPWHO_ALLOW_COUNTRIES", True))
            if app.config.get(key) is not None
        ]

        def look_up() -> Optional[Response]:
            info = self._resolve(client)
            request.environ[_ENVIRON_KEY] = g.ipwho = info
            for guard in guards:
                refused = guard.check()
                if refused is not None:
                    return refused
            return None

        app.extensions["ipwho"] = client
        app.before_request(look_up)

    def _resolve(self, client: Client) -> IPWhoInfo:
        # ensure_sync: an async function's coroutine would otherwise read as true,
        # and an async skip would skip every request.
        if self.skip is not None and current_app.ensure_sync(self.skip)():
            return IPWhoInfo(error="skipped")
        if self.get_ip is not None:
            value = current_app.ensure_sync(self.get_ip)()
        else:
            # ProxyFix, if you use it, has already applied X-Forwarded-For.
            value = request.remote_addr
        ip = public_ip(value)
        if ip is None:
            return client.no_public_ip("X-Forwarded-For" in request.headers, "Check ProxyFix's x_for, or get_ip.")
        return client.lookup(ip)
