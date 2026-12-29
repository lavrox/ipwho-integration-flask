"""Run against an installed package, outside the repository: requests through a
real Flask app, with a stand-in for the API."""

import json

from flask import Flask, g

import ipwho_flask


def transport(url, headers, timeout):
    data = {"geoLocation": {"countryCode": "DE"}}
    return 200, json.dumps({"success": True, "data": data}).encode()


app = Flask(__name__)
app.config["IPWHO_API_KEY"] = "test-key"
ipwho_flask.IPWho(app, transport=transport, get_ip=lambda: "91.0.0.1")


def home():
    return {"country_code": g.ipwho.country_code}


app.add_url_rule("/", "home", home)
app.add_url_rule("/shop", "shop", ipwho_flask.block_countries(["DE"])(home))

assert "site-packages" in ipwho_flask.__file__, ipwho_flask.__file__
client = app.test_client()
assert client.get("/").get_json() == {"country_code": "DE"}
assert client.get("/shop").status_code == 403
print(f"ok: ipwho-flask {ipwho_flask.__version__} installed from the wheel")
