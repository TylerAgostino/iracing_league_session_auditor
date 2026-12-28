"""
Fetch and normalize the weather forecast referenced by a session object.

Every session payload from the iRacing API carries a ``weather.weather_url``
pointing at a signed JSON document that holds the time-stepped forecast for
that session. The document is an array of hourly forecast blocks::

    [
        {
            "index": 0,
            "time_offset": -385,            # minutes relative to session start
            "timestamp": "2024-04-13T12:00:00",
            "air_temp": 1863,               # scaled: hundredths of a degree C
            "rel_humidity": 9999,           # scaled: hundredths of a percent
            "cloud_cover": 766,             # scaled: tenths of a percent
            "precip_amount": 42,            # scaled: tenths of mm/hour
            "precip_chance": 10000,         # scaled: hundredths of a percent
            "pressure": 9671,               # scaled: tenths of a hPa
            "wind_speed": 607,              # scaled: hundredths of a m/s
            "wind_dir": 239,                # degrees
            "allow_precip": true,
            "affects_session": false,
            "is_sun_up": true,
            "valid_stats": true
        },
        ...
    ]

iRacing does not document this schema officially; the scaling factors above
match the community-maintained clients that consume the same endpoint. This
module decodes the scaled integers into plain floats so downstream code never
has to know about them.

Normalization is defensive: unknown or missing fields become ``None`` and a
note is appended to ``errors``; a malformed document yields an empty timeline
rather than an exception at request time.
"""

import json
import logging
from datetime import datetime
from typing import Any

import requests

log = logging.getLogger(__name__)

FETCH_TIMEOUT_SECONDS = 15.0

# Scaling factors applied to the raw integer fields (value / divisor = float).
_SCALING = {
    "air_temp": 100.0,
    "rel_humidity": 100.0,
    "cloud_cover": 10.0,
    "precip_amount": 10.0,
    "precip_chance": 100.0,
    "pressure": 10.0,
    "wind_speed": 100.0,
}

# Normalized field name -> raw field name in the forecast document.
_FIELDS = {
    "temp_c": "air_temp",
    "humidity_pct": "rel_humidity",
    "cloud_pct": "cloud_cover",
    "precip_mm_per_hr": "precip_amount",
    "precip_chance_pct": "precip_chance",
    "pressure_hpa": "pressure",
    "wind_speed_mps": "wind_speed",
    "wind_dir_deg": "wind_dir",
}

# Keys a wrapped forecast document might store the block list under.
_LIST_KEYS = ("forecasts", "forecast", "weather", "blocks", "data", "keyframes")

# event_type -> weather condition for session-configured event timelines.
# Codes 1 (partly cloudy), 6 (light rain) and 7 (moderate rain) were
# verified against a live session observed in-game on 2026-12-14; the rest
# are league-inferred: cloudiness scales 0-3, fog 4-5, rain 6-9. Unknown
# codes render as "Event <code>" rather than an invented condition.
EVENT_TYPE_LABELS = {
    0: "Clear",
    1: "Partly Cloudy",
    2: "Mostly Cloudy",
    3: "Overcast",
    4: "Light Fog",
    5: "Heavy Fog",
    6: "Light Rain",
    7: "Moderate Rain",
    8: "Heavy Rain",
    9: "Spotty Rain",
}


def event_type_label(event_type: int) -> str:
    """Readable condition name for an event code; raw code when unknown."""
    return EVENT_TYPE_LABELS.get(event_type, f"Event {event_type}")


def parse_event_timeline(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Normalize an event timeline document's keyframes.

    Returns ``[{"event_type", "start_min", "label"}]`` sorted by
    ``start_min`` (minutes from session start); frames without an integer
    event type or a numeric offset are skipped.
    """
    events: list[dict[str, Any]] = []
    for frame in payload.get("keyframes", []):
        if not isinstance(frame, dict):
            continue
        event_type = frame.get("event_type")
        offset = frame.get("time_offset")
        if isinstance(event_type, bool) or not isinstance(event_type, int):
            continue
        if isinstance(offset, bool) or not isinstance(offset, (int, float)):
            continue
        events.append(
            {
                "event_type": event_type,
                "start_min": float(offset),
                "label": event_type_label(event_type),
            }
        )
    events.sort(key=lambda event: event["start_min"])
    return events


FORECAST_FIELDS = (
    "index",
    "minutes_from_start",
    "timestamp",
    "temp_c",
    "humidity_pct",
    "cloud_pct",
    "precip_mm_per_hr",
    "precip_chance_pct",
    "pressure_hpa",
    "wind_speed_mps",
    "wind_dir_deg",
    "allow_precip",
    "affects_session",
    "is_sun_up",
)


def _decode_block(block: dict[str, Any], errors: list[str]) -> dict[str, Any]:
    """Decode one raw forecast block into normalized units."""
    point: dict[str, Any] = {name: None for name in FORECAST_FIELDS}

    index = block.get("index")
    if isinstance(index, int):
        point["index"] = index

    offset = block.get("time_offset")
    if isinstance(offset, (int, float)):
        point["minutes_from_start"] = float(offset)

    timestamp = block.get("timestamp")
    if isinstance(timestamp, str) and timestamp:
        try:
            datetime.fromisoformat(timestamp)
            point["timestamp"] = timestamp
        except ValueError:
            errors.append(f"unparseable timestamp {timestamp!r}")

    for name, raw in _FIELDS.items():
        value = block.get(raw)
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            continue
        divisor = 1.0 if raw == "wind_dir" else _SCALING[raw]
        point[name] = value / divisor

    for flag in ("allow_precip", "affects_session", "is_sun_up"):
        if isinstance(block.get(flag), bool):
            point[flag] = block[flag]

    return point


def extract_blocks(payload: Any) -> list[dict[str, Any]]:
    """
    Return the forecast block list from a decoded forecast document.

    Handles both the real format (the document *is* the block array) and a
    wrapped variant where the array sits under a well-known key.
    """
    if isinstance(payload, list):
        return [b for b in payload if isinstance(b, dict)]
    if isinstance(payload, dict):
        for key in _LIST_KEYS:
            value = payload.get(key)
            if isinstance(value, list):
                return [b for b in value if isinstance(b, dict)]
    return []


def _is_event_timeline(payload: Any) -> bool:
    """
    True for a session-configured weather event timeline: a ``keyframes``
    list where no frame carries any forecast value field (only
    ``event_type``/``index``/``time_offset``), as published for
    ``weather_id == "LOCAL"`` sessions. It states *when* weather events
    happen, not temperature/humidity/cloud/precip values - nothing to plot.
    """
    if not isinstance(payload, dict):
        return False
    frames = payload.get("keyframes")
    if not isinstance(frames, list) or not frames:
        return False
    raw_names = set(_FIELDS.values())
    return all(
        not (isinstance(frame, dict) and raw_names & frame.keys())
        for frame in frames
    )


def parse_forecast(payload: Any) -> dict[str, Any]:
    """
    Normalize a decoded forecast document.

    Returns ``{"points": [...], "errors": [...]}`` sorted by
    ``minutes_from_start`` (blocks without an offset keep document order).
    """
    errors: list[str] = []
    if _is_event_timeline(payload):
        # Event timeline: a weather schedule, not a value forecast. It is
        # charted as a condition strip (see weather_chart), so report it as
        # events instead of points.
        return {"points": [], "events": parse_event_timeline(payload), "errors": []}
    blocks = extract_blocks(payload)
    if not blocks:
        errors.append("forecast document contains no forecast blocks")
        return {"points": [], "errors": errors}

    points = [_decode_block(block, errors) for block in blocks]
    points.sort(key=lambda p: (p["minutes_from_start"] is None, p["minutes_from_start"]))
    return {"points": points, "errors": errors}


def fetch_forecast(weather_url: str) -> dict[str, Any]:
    """
    Fetch and normalize the forecast at ``weather.weather_url``.

    Never raises: transport or decode failures produce ``{"points": [],
    "errors": [...]}`` so interaction handlers can report them in-channel.
    """
    if not weather_url:
        return {"points": [], "errors": ["no weather_url on session"]}
    try:
        response = requests.get(weather_url, timeout=FETCH_TIMEOUT_SECONDS)
        response.raise_for_status()
        payload = json.loads(response.text)
    except requests.RequestException as exc:
        log.warning(f"Failed to fetch weather forecast: {exc}")
        return {"points": [], "errors": [f"fetch failed: {exc}"]}
    except (ValueError, TypeError) as exc:
        log.warning(f"Weather forecast body was not valid JSON: {exc}")
        return {
            "points": [],
            "errors": [f"invalid JSON: {exc}"],
            "raw_head": response.text[:4096],
        }
    parsed = parse_forecast(payload)
    if not parsed["points"] and not parsed.get("events"):
        # Unrecognized document shape: keep the head so it can be learned
        # from a debug dump instead of guessing from the error string.
        parsed["raw_head"] = response.text[:4096]
    return parsed


def convert_temp(temp_c: float | None, use_fahrenheit: bool) -> float | None:
    """Convert a Celsius value for display; ``None`` passes through."""
    if temp_c is None:
        return None
    if use_fahrenheit:
        return temp_c * 9.0 / 5.0 + 32.0
    return temp_c


_HEAT_PHASE_ORDER: tuple[str, ...] = (
    "Practice",
    "Qualifying",
    "Heats",
    "Consolation",
    "Warmup",
    "Feature",
)

# heat_ses_info field carrying each heat-phase block's configured length.
_HEAT_LENGTH_KEYS: dict[str, str] = {
    "Practice": "pre_qual_practice_length_minutes",
    "Qualifying": "qual_length_minutes",
    "Heats": "heat_length_minutes",
    "Consolation": "consolation_first_session_length_minutes",
    "Warmup": "pre_main_practice_length_minutes",
    "Feature": "main_length_minutes",
}


def _usable_time_offsets(session: dict[str, Any]) -> list[float] | None:
    """
    Strictly increasing ``weather.simulated_time_offsets`` as floats, or
    ``None`` when absent or malformed. These are minutes from session start,
    on the simulation clock, at which each subsession after the first begins.
    """
    weather = session.get("weather")
    if not isinstance(weather, dict):
        return None
    offsets = weather.get("simulated_time_offsets")
    if not isinstance(offsets, list) or not offsets:
        return None
    values: list[float] = []
    for raw in offsets:
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            return None
        values.append(float(raw))
    if any(current <= previous for previous, current in zip(values, values[1:])):
        return None
    return values


def _heat_phase_labels(subsession_count: int) -> list[str] | None:
    """
    Heat running order for a session with ``subsession_count`` subsessions, or
    ``None`` when the count is not a recognized heat format. Consolation runs
    in the six-block format and is dropped in the five-block one.
    """
    if subsession_count == len(_HEAT_PHASE_ORDER):
        return list(_HEAT_PHASE_ORDER)
    without_consolation = [phase for phase in _HEAT_PHASE_ORDER if phase != "Consolation"]
    if subsession_count == len(without_consolation):
        return without_consolation
    return None


def session_schedule(session: dict[str, Any]) -> list[dict[str, Any]]:
    """
    Derive on-track time segments from a session payload's timing fields.

    Returns segments in track order as ``{"label", "start_min", "length_min"}``
    with minutes measured from session start, so the chart can band the
    forecast timeline. Only fields that carry a usable length are emitted:
    missing or zero-length segments are skipped.

    Heat racing is derived entirely from ``heat_ses_info``: its phase lengths
    supersede the top-level timing fields (whose ``qualify_length``/
    ``race_length`` describe a non-heat template, not the run order), and
    heats collapse to a single block since the payload exposes heat length,
    not a heat count. For non-heat sessions, qualifying gets its own band
    when it is lone qualifying or when no race follows it.

    Config-derived lengths are contiguous by nature, but real sessions have
    lobby/cooldown gaps between subsessions; ``_apply_simulated_start_offsets``
    re-anchors the segment starts with the payload's own subsession start
    offsets when they are verifiably usable, and omits the schedule
    entirely when time acceleration makes their placement undefined.
    """
    segments: list[dict[str, Any]] = []
    offset = 0

    def add(label: str, length: Any) -> None:
        nonlocal offset
        if isinstance(length, (int, float)) and length > 0:
            segments.append(
                {"label": label, "start_min": offset, "length_min": length}
            )
            offset += length

    heat_info = session.get("heat_ses_info")
    if session.get("is_heat_racing") and isinstance(heat_info, dict):
        offsets = _usable_time_offsets(session)
        phase_labels = (
            _heat_phase_labels(len(offsets) + 1) if offsets is not None else None
        )
        if phase_labels is not None:
            # The payload's subsession offsets enumerate the blocks that
            # actually run. iRacing's consolation flags (run_always /
            # num_to_consolation) are unreliable, but an offset landing on
            # the consolation slot proves it does. Build exactly that many
            # blocks in heat running order; _apply_simulated_start_offsets
            # then anchors each to its real clock start.
            for phase in phase_labels:
                length = heat_info.get(_HEAT_LENGTH_KEYS[phase])
                if isinstance(length, bool) or not isinstance(length, (int, float)):
                    length = 0
                segments.append(
                    {"label": phase, "start_min": offset, "length_min": length}
                )
                offset += length
            return _apply_simulated_start_offsets(segments, session)
        # No usable offsets: fall back to the configured phase lengths alone.
        # Heats collapse to one block, consolation is included only when its
        # flags say so, and pre-main practice is the warmup between the last
        # heat and the feature, not a slot before the heats.
        add("Practice", heat_info.get("pre_qual_practice_length_minutes"))
        add("Qualifying", heat_info.get("qual_length_minutes"))
        add("Heats", heat_info.get("heat_length_minutes"))
        if heat_info.get("consolation_run_always") or heat_info.get(
            "consolation_num_to_consolation"
        ):
            add("Consolation", heat_info.get("consolation_first_session_length_minutes"))
        add("Warmup", heat_info.get("pre_main_practice_length_minutes"))
        add("Feature", heat_info.get("main_length_minutes"))
        return _apply_simulated_start_offsets(segments, session)

    add("Warmup", session.get("warmup_length"))
    add("Practice", session.get("practice_length"))
    race_length = session.get("race_length")
    has_race = any(
        isinstance(limit, (int, float)) and limit > 0
        for limit in (race_length, session.get("race_laps"))
    )
    if session.get("lone_qualify") or not has_race:
        add("Qualifying", session.get("qualify_length"))
    add("Race", race_length)

    return _apply_simulated_start_offsets(segments, session)


def _apply_simulated_start_offsets(
    segments: list[dict[str, Any]], session: dict[str, Any]
) -> list[dict[str, Any]]:
    """
    Re-anchor segment starts with ``weather.simulated_time_offsets``.

    The weather block of a session payload lists, in minutes from session
    start, where each subsession after the first begins — lobby gaps
    between the configured phase lengths included. iRacing publishes no
    contract for these fields, so they are consumed raw, exactly as every
    public client (Aydsko, the php/node/python SDKs, session-posting
    bots) does, and only when an explicit ``simulated_time_multiplier``
    accompanies them. When the offsets pair one-to-one with the derived
    segments (exactly one per segment after the first, strictly
    increasing) they become the starts; lengths stay as configured, so
    the slack between one segment's end and the next segment's start
    renders as a gap. Any other shape (count mismatch, non-numeric, not
    increasing) keeps the contiguous config placement.

    Under time acceleration (multiplier present and not 1) usable offsets
    are still applied: the offsets live on the weather block, and the
    weather timeline runs on the session clock, so the payload states
    subsession placement on that clock directly. Only when accelerated
    offsets are missing or malformed is no placement invented - bands are
    omitted (the chart renders without them) and a warning records why.
    """
    weather = session.get("weather")
    if not isinstance(weather, dict):
        return segments
    multiplier = weather.get("simulated_time_multiplier")
    accelerated = (
        isinstance(multiplier, int)
        and not isinstance(multiplier, bool)
        and multiplier != 1
    )
    offsets = weather.get("simulated_time_offsets")
    offsets_ok = (
        isinstance(offsets, list)
        and len(offsets) == len(segments) - 1
        and all(
            not isinstance(o, bool) and isinstance(o, (int, float))
            for o in offsets
        )
    )
    starts = [0.0] + [float(o) for o in offsets] if offsets_ok else []
    if offsets_ok and any(
        current <= previous for previous, current in zip(starts, starts[1:])
    ):
        offsets_ok = False
    if accelerated:
        if not offsets_ok:
            log.warning(
                "simulated_time_multiplier=%s: time acceleration active and "
                "simulated_time_offsets are missing or malformed; subsession "
                "placement on the weather clock is undefined, omitting bands",
                multiplier,
            )
            return []
    elif multiplier != 1 or not offsets_ok:
        return segments
    for index, (segment, start) in enumerate(zip(segments, starts)):
        length = segment["length_min"]
        if index + 1 < len(starts):
            # A configured length can overshoot the next subsession's
            # start (heat blocks report a per-run length, not the whole
            # block's span); the payload's own offsets bound it.
            length = min(length, starts[index + 1] - start)
        segment["start_min"] = start
        segment["length_min"] = length
    return segments


def session_uses_fahrenheit(session: dict[str, Any]) -> bool:
    """
    True when the session's weather block is configured for imperial units.

    iRacing encodes ``temp_units`` as 0 = Imperial, 1 = Metric on the weather
    block; a missing block is treated as metric.
    """
    weather = session.get("weather")
    if not isinstance(weather, dict):
        return False
    return weather.get("temp_units") == 0


def session_start_clock_hour(session: dict[str, Any]) -> float | None:
    """
    Hour of day (0-24, fractional) of the simulation clock at timeline
    offset 0, for the weather timeline's clock axis.

    The weather document's clock is the simulation clock, whose date-time
    at offset 0 is ``simulated_start_time``; the clock advances
    ``session_clock_multiplier`` minutes per timeline minute. The weather
    block's ``time_of_day`` is the sky-lighting setting, not the offset-0
    clock (real payloads pair it with unrelated start times), so it is
    deliberately ignored. ``None`` when there is no usable start time (the
    chart then labels its axis in minutes from session start).
    """
    weather = session.get("weather")
    if not isinstance(weather, dict):
        return None
    start = weather.get("simulated_start_time")
    if not isinstance(start, str):
        return None
    try:
        parsed = datetime.fromisoformat(start)
    except ValueError:
        return None
    return parsed.hour + parsed.minute / 60.0 + parsed.second / 3600.0


def session_clock_multiplier(session: dict[str, Any]) -> float:
    """
    Minutes of simulation clock advanced per timeline minute, i.e. the
    weather block's ``simulated_time_multiplier``; 1.0 when absent or
    unusable.
    """
    weather = session.get("weather")
    if not isinstance(weather, dict):
        return 1.0
    multiplier = weather.get("simulated_time_multiplier")
    if isinstance(multiplier, bool):
        return 1.0
    if isinstance(multiplier, (int, float)) and multiplier > 0:
        return float(multiplier)
    return 1.0
