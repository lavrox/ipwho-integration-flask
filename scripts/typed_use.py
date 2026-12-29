"""Type-checked with mypy --strict against the installed wheel, never run. Each
"type: ignore" must be needed: if the annotations were missing, mypy would
report it as unused and fail."""

from flask import Blueprint, Flask, request

from ipwho_flask import IPWho, IPWhoError, IPWhoInfo, allow_countries, block_countries


def skip() -> bool:
    return request.path == "/favicon.ico"


def get_ip() -> str | None:
    return request.headers.get("CF-Connecting-IP")


def on_error(error: IPWhoError) -> None:
    print(error.code, error.status)


app = Flask(__name__)
ipwho = IPWho(skip=skip, get_ip=get_ip, on_error=on_error, on_block=lambda: ("no", 451))
ipwho.init_app(app)

members = Blueprint("members", __name__)
members.before_request(allow_countries(("AU",), unknown="block").check)


@app.get("/shop")
@block_countries(["AQ"], status=451)
def shop() -> str:
    return "Open"


def currency(info: IPWhoInfo) -> str:
    return info.currency or "USD"


IPWho(app, transport="x")  # type: ignore[arg-type]
block_countries("DE")  # type: ignore[arg-type]
