"""A stand-in for the API. No key, no network."""

import json
import threading
from pathlib import Path

# A reply captured from GET /ip/91.0.0.1?get=geoLocation,timezone,currency,security
GERMANY = json.loads((Path(__file__).parent / "reply-91.0.0.1.json").read_text(encoding="utf-8"))


def reply(status, body=GERMANY):
    return status, body if isinstance(body, bytes) else json.dumps(body).encode()


class FakeApi:
    """A transport that records its calls. `answer(n)` gives the nth reply."""

    def __init__(self, answer=lambda n: reply(200)):
        self.answer = answer
        self.calls = []
        self._lock = threading.Lock()

    def __call__(self, url, headers, timeout):
        with self._lock:
            self.calls.append((url, headers, timeout))
            n = len(self.calls)
        return self.answer(n)
