"""A small Flask app. From the repository root:

    pip install .
    IPWHO_API_KEY=your-key TRUSTED_PROXIES=1 flask --app example/app run
    curl -H 'X-Forwarded-For: 91.0.0.1' http://127.0.0.1:5000/

TRUSTED_PROXIES=1 lets the header above stand in for a visitor's address while
you test. In production, set it to the number of proxies you really have.
"""

import os

from flask import Flask, g, request
from werkzeug.middleware.proxy_fix import ProxyFix

from ipwho_flask import IPWho, allow_countries, block_countries

app = Flask(__name__)
proxies = int(os.environ.get("TRUSTED_PROXIES", "0"))
if proxies:
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=proxies)
IPWho(app, skip=lambda: request.path == "/favicon.ico")


@app.get("/")
def home():
    info = g.ipwho
    return {
        "country_code": info.country_code,
        "currency": info.currency,
        "timezone": info.timezone,
        "is_vpn": info.is_vpn,
        "is_tor": info.is_tor,
        "error": info.error,
    }


# Refused for the listed countries.
@app.get("/shop")
@block_countries(os.environ.get("BLOCKED_COUNTRIES", "AQ").split(","))
def shop():
    return f"Shop open. Prices in {g.ipwho.currency or 'USD'}.\n"


# Only for Australia and New Zealand, and refused when the country is unknown.
@app.get("/anz")
@allow_countries(["AU", "NZ"], unknown="block")
def anz():
    return "Kia ora, and g’day.\n"
