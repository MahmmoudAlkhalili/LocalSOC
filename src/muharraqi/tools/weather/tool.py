"""Current weather via Open-Meteo - free, no API key, stdlib only."""

from __future__ import annotations

import json
import urllib.parse
import urllib.request
from collections.abc import Mapping
from typing import Any

from muharraqi.core.tools import ToolResult
from muharraqi.tools.context import ToolContext
from muharraqi.tools.registry import tool

#: Where Ahmed lives; used when no city is named.
_DEFAULT_CITY = "Muharraq"

_GEOCODE_URL = "https://geocoding-api.open-meteo.com/v1/search?count=1&name={name}"
_FORECAST_URL = (
    "https://api.open-meteo.com/v1/forecast?latitude={lat}&longitude={lon}"
    "&current=temperature_2m,relative_humidity_2m,wind_speed_10m,weather_code"
)

#: WMO weather codes -> speakable conditions (the common ones; unknown codes
#: fall back to the number rather than a guess).
_CONDITIONS = {
    0: "clear sky",
    1: "mostly clear",
    2: "partly cloudy",
    3: "overcast",
    45: "fog",
    48: "icy fog",
    51: "light drizzle",
    53: "drizzle",
    55: "heavy drizzle",
    61: "light rain",
    63: "rain",
    65: "heavy rain",
    71: "light snow",
    73: "snow",
    75: "heavy snow",
    80: "rain showers",
    81: "rain showers",
    82: "violent rain showers",
    95: "thunderstorm",
    96: "thunderstorm with hail",
    99: "thunderstorm with heavy hail",
}


def _fetch_json(url: str) -> dict[str, Any]:
    """Injectable seam: tests replace this to avoid the network."""
    request = urllib.request.Request(url, headers={"User-Agent": "muharraqi/0.1"})
    with urllib.request.urlopen(request, timeout=8) as response:
        loaded = json.loads(response.read().decode("utf-8"))
    if not isinstance(loaded, dict):
        raise ValueError("unexpected response shape")
    return loaded


_SCHEMA = {
    "type": "OBJECT",
    "properties": {
        "city": {
            "type": "STRING",
            "description": "City name in English, e.g. 'Manama'. Omit for the home city.",
        },
    },
}


@tool(
    name="weather",
    description=(
        "Current weather for a city: temperature, condition, humidity and "
        "wind. Defaults to the user's home city (Muharraq, Bahrain) when no "
        "city is named. Use whenever the user asks about the weather, heat, "
        "rain, or what it is like outside."
    ),
    parameters=_SCHEMA,
    timeout_seconds=15.0,
)
def weather(arguments: Mapping[str, Any], context: ToolContext) -> ToolResult:
    city = str(arguments.get("city") or "").strip() or _DEFAULT_CITY

    try:
        geocoded = _fetch_json(_GEOCODE_URL.format(name=urllib.parse.quote(city)))
        matches = geocoded.get("results") or []
        if not matches:
            return ToolResult.failure(f"No place called {city!r} was found.")
        place = matches[0]

        forecast = _fetch_json(
            _FORECAST_URL.format(lat=place["latitude"], lon=place["longitude"])
        )
        current = forecast.get("current") or {}
    except Exception as exc:  # noqa: BLE001 - any network trouble is one honest answer
        return ToolResult.failure(f"Could not reach the weather service: {exc}")

    temperature = current.get("temperature_2m")
    humidity = current.get("relative_humidity_2m")
    wind = current.get("wind_speed_10m")
    code = current.get("weather_code")
    if temperature is None:
        return ToolResult.failure("The weather service answered without a temperature.")

    condition = _CONDITIONS.get(code, f"condition code {code}") if code is not None else None
    where = place.get("name", city)
    country = place.get("country")
    location = f"{where}, {country}" if country else where

    parts = [f"{location}: {temperature:.0f} degrees Celsius"]
    if condition:
        parts.append(condition)
    if humidity is not None:
        parts.append(f"{humidity:.0f} percent humidity")
    if wind is not None:
        parts.append(f"wind {wind:.0f} km/h")
    return ToolResult.ok(", ".join(parts) + ".")
