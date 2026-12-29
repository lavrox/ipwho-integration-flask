"""IPWho.org IP geolocation for Flask. API reference: https://www.ipwho.org/docs"""

from ._core import IPWho as IPWhoInfo
from ._core import IPWhoError
from ._version import __version__
from .extension import CountryGuard, IPWho, allow_countries, block_countries

__all__ = ["CountryGuard", "IPWho", "IPWhoError", "IPWhoInfo", "allow_countries", "block_countries", "__version__"]
