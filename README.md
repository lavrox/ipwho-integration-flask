# ipwho-flask

IP geolocation for [Flask](https://flask.palletsprojects.com), using the [IPWho.org](https://www.ipwho.org) IP geolocation API. Add one line and each request carries the visitor's country, currency, time zone and VPN and Tor flags. Block or allow countries with a config value or a decorator.

No dependencies beyond Flask. Tested with Flask 3.0 on Python 3.10 and Flask 3.1 on Python 3.15.

## Install

```bash
pip install ipwho-flask
```

Until the first release, install from GitHub: `pip install git+https://github.com/lavrox/ipwho-integration-flask.git`.

## Set up

Get an API key from the [free plan](https://www.ipwho.org/free-plan) (2,000 lookups a day, no card), and keep it on your server:

```bash
export IPWHO_API_KEY=your-key
```

## Use

```python
from flask import Flask, g
from ipwho_flask import IPWho, allow_countries, block_countries

app = Flask(__name__)
# app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)  # ONLY behind your own proxy: see "Behind a proxy"
IPWho(app)  # sets g.ipwho


@app.get("/")
def home():
    info = g.ipwho
    return {"country": info.country_code, "currency": info.currency,
            "timezone": info.timezone, "vpn": info.is_vpn}


@app.get("/shop")
@block_countries(["AQ"])
def shop():
    return "Open"


@app.get("/members")
@allow_countries(["AU", "NZ"])
def members():
    return "Welcome"
```

With an app factory, create `ipwho = IPWho()` and call `ipwho.init_app(app)` after loading your config. The package ships type hints.

## What `g.ipwho` holds

For the address `91.0.0.1`:

| Field | Example | |
| --- | --- | --- |
| `ip` | `"91.0.0.1"` | The public address that was looked up. |
| `country_code` | `"DE"` | Two-letter country code. |
| `country` | `"Germany"` | |
| `is_eu` | `True` | Is the country in the EU. |
| `currency` | `"EUR"` | The currency of the country. |
| `timezone` | `"Europe/Berlin"` | IANA time zone name. |
| `is_vpn` | `False` | VPN flag. |
| `is_tor` | `False` | Tor flag. |
| `data` | `{"geoLocation": ..., "timezone": ..., "currency": ..., "security": ...}` | The API's reply, with its own key names (for example `postal_Code`). |
| `error` | `None` | Why there is no answer, if there is none. |

Any field can be `None`. `region` and `city` often are. Location from an IP address is an estimate, and a visitor using a VPN can appear to be in another country. The VPN and Tor flags are basic signals, not a fraud check.

## Block or allow countries

For the whole app, set config before `IPWho(app)`:

```python
app.config["IPWHO_BLOCK_COUNTRIES"] = ["AQ"]
# or: IPWHO_ALLOW_COUNTRIES = ["AU"], IPWHO_UNKNOWN = "block", IPWHO_BLOCK_STATUS = 451
```

For single views, one of these under the route:

```python
@block_countries(["AQ"])                      # 403 for these
@block_countries(["AQ"], status=451)          # your own status
@allow_countries(["AU"], unknown="block")     # only these
@block_countries(["AQ"], on_block=lambda: redirect("/not-available"))  # your own response
```

For a blueprint: `members.before_request(allow_countries(["AU"]).check)`.

The rules need `IPWho(app)`; without it they raise rather than let anyone through. A refusal is marked `Cache-Control: private, no-store` (your own response keeps a `Cache-Control` header if it sets one). If a CDN or page cache answers without running your app, your rules don't run, so don't let it cache the pages you guard. With a caching decorator, put it below the country decorator, not above it.

## When there is no answer

**By default, a visitor whose country is unknown is let through**, by both block and allow lists. This includes the case where your daily lookups have run out. Pass `unknown="block"` (or set `IPWHO_UNKNOWN = "block"` for the app-wide lists) to refuse unknown visitors instead. That also refuses visitors on your own machine or private network, and every new visitor while lookups can't be made.

A country that is already known stays known: if a later lookup for that address fails or is refused, the last answer is used.

A failed lookup never fails the request (an error raised by your own `get_ip` or `skip` does, like any other error in your code). `g.ipwho.error` says what happened:

| `error` | Meaning |
| --- | --- |
| `no_public_ip` | The address is private, local or missing. Nothing was sent. |
| `not_found` | The API does not recognise the address. |
| `skipped` | Your `skip` function returned true. |
| `timeout`, `network_error`, `bad_response`, `http_500`, `runtime_unavailable` and similar | The lookup failed. It is tried again after a minute. |
| `invalid_api_key`, `missing_entitlement`, `rate_limit_exceeded`, `burst_limit_exceeded` and other [API refusals](https://www.ipwho.org/docs/gettingstarted/errors) (401, 403, 429) | The API refused. The extension stops calling for a minute (a second for the burst limit), then tries again. |

Failures are logged as warnings on the `ipwho_flask` logger. Pass `on_error` to send them elsewhere. Your key is never in them.

## Behind a proxy

The extension looks up `request.remote_addr`. Behind a proxy or load balancer, use Werkzeug's [ProxyFix](https://flask.palletsprojects.com/en/stable/deploying/proxy_fix/) and set `x_for` to the number of proxies you control:

```python
from werkzeug.middleware.proxy_fix import ProxyFix

app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
```

Too low, and every visitor looks like your proxy: they all get no country, or the proxy's country, and no error says so. Too high, and a visitor can choose their own address and get past your rules. With no proxy, don't use it. On a host that puts the address in its own header, pass `get_ip`:

```python
IPWho(app, get_ip=lambda: request.headers.get("CF-Connecting-IP"))  # only if Cloudflare is in front
```

The guide to [a visitor's real IP address](https://www.ipwho.org/guides/get-visitor-ip-address) covers common hosts.

## Lookups and caching

The lookup runs before every request, including static files and unknown URLs, and the app-wide rules apply to them. Each new visitor address uses one lookup (IPv6 addresses in the same /64 share one). The answer is kept in memory for 24 hours, and requests that arrive together share one lookup. At most 100 calls to the API can be in progress in one process: if that many are stuck (a DNS fault, say), further new addresses get `network_error` without a call until one returns. A restart empties the cache, and each process keeps its own. Bots have IP addresses too, so count their traffic when you choose a plan.

## Options

Values go in `app.config`, functions are keyword arguments of `IPWho(...)`.

| Option | Default | |
| --- | --- | --- |
| `IPWHO_API_KEY` | the `IPWHO_API_KEY` environment variable | Sent in the `X-API-Key` header, never in the URL. |
| `IPWHO_TIMEOUT` | `1.5` | Longest a request waits for a lookup, in seconds. |
| `IPWHO_CACHE_TTL` | `86400` | How long an answer is kept, in seconds. |
| `IPWHO_MAX_ENTRIES` | `10000` | Most addresses kept in memory. |
| `IPWHO_BLOCK_COUNTRIES`, `IPWHO_ALLOW_COUNTRIES` | none | App-wide rules. |
| `IPWHO_UNKNOWN` | `"allow"` | For the app-wide rules: `"block"` refuses unknown countries. |
| `IPWHO_BLOCK_STATUS` | `403` | For the app-wide rules. |
| `get_ip()` | `request.remote_addr` | Where the visitor's address comes from. |
| `skip()` | none | Return true to make no lookup. Country rules then treat the country as unknown. |
| `on_block()` | none | Your own response for the app-wide rules. |
| `on_error(error)` | logs a warning | A plain function. Has `error.code` and `error.status`. |
| `transport(url, headers, timeout)` | standard library HTTPS | A plain function returning `(status, body)`. For tests or an outbound proxy. It must not follow redirects. |

The built-in transport does not read the `HTTPS_PROXY` environment variable.

## Privacy

The extension sends visitors' IP addresses to IPWho.org. IP addresses can be personal data, so say so in your privacy notice.

## Links

- [IPWho.org](https://www.ipwho.org)
- [Free API key](https://www.ipwho.org/free-plan)
- [API documentation](https://www.ipwho.org/docs)
- [Block or redirect visitors by country](https://www.ipwho.org/guides/block-countries)
- [Source](https://github.com/lavrox/ipwho-integration-flask)

Built and run by [Lavrox](https://lavrox.com). MIT licence.
