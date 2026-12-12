"""
Render a weather forecast timeline as a PNG image.

Produces a four-panel chart (temperature, humidity, cloud cover,
precipitation) sharing a single time axis, built from the normalized points
of ``weather_forecast.parse_forecast``. The output is PNG bytes ready to
attach to a Discord message.
"""

import io
import logging
from datetime import datetime, timedelta

import matplotlib

matplotlib.use("Agg")  # headless rendering; must precede pyplot import

from matplotlib import dates as mdates  # noqa: E402
from matplotlib import pyplot as plt  # noqa: E402

from . import weather_forecast  # noqa: E402

log = logging.getLogger(__name__)

FIGSIZE = (10, 11)
DPI = 110

# Dark-mode styling: the image lands in Discord embeds, usually viewed in a
# dark client, so the chart matches instead of glaring white.
DARK_STYLE = {
    "figure.facecolor": "#14161d",
    "axes.facecolor": "#1c1f28",
    "axes.edgecolor": "#454b5c",
    "axes.labelcolor": "#e8eaf0",
    "grid.color": "#3a404f",
    "xtick.color": "#c9cedb",
    "ytick.color": "#c9cedb",
    "text.color": "#e8eaf0",
    "legend.facecolor": "#1c1f28",
    "legend.edgecolor": "#454b5c",
    "legend.labelcolor": "#e8eaf0",
}

TEMP_COLOR = "#ff8c42"
HUMIDITY_COLOR = "#2dd4a0"
CLOUD_COLOR = "#8b8bf5"
PRECIP_COLOR = "#8fd460"
CHANCE_COLOR = "#ff5fa2"
SESSION_START_COLOR = "#aab2c8"

# Schedule band colors per session segment label.
SEGMENT_COLORS = {
    "Warmup": "#8892b0",
    "Practice": "#4c8dff",
    "Qualifying": "#e6c84f",
    "Heats": "#f2994a",
    "Consolation": "#4cd0e0",
    "Feature": "#eb5757",
    "Race": "#58d5a5",
}
DEFAULT_SEGMENT_COLOR = "#8892b0"


def _time_values(points: list[dict]) -> list:
    """Plot-time for each point: datetimes when available else minute offsets."""
    stamps = []
    for point in points:
        value = point.get("timestamp")
        if value:
            try:
                stamps.append(datetime.fromisoformat(value))
                continue
            except ValueError:
                pass
        stamps.append(None)

    if all(stamp is not None for stamp in stamps):
        return stamps

    # Fall back to minute offsets from session start.
    minutes = [
        point.get("minutes_from_start")
        if point.get("minutes_from_start") is not None
        else 0.0
        for point in points
    ]
    return minutes


def render_forecast_chart(
    points: list[dict],
    title: str,
    use_fahrenheit: bool = False,
    schedule: list[dict] | None = None,
) -> bytes:
    """
    Render the forecast timeline and return PNG bytes.

    ``points`` are the normalized dicts from ``weather_forecast``; fields that
    are ``None`` are simply omitted from their panel. ``schedule`` segments
    from ``weather_forecast.session_schedule`` are drawn as labeled bands
    aligned to session start.
    """
    if not points:
        raise ValueError("cannot render a chart with no forecast points")

    times = _time_values(points)
    is_datetimes = isinstance(times[0], datetime)
    temp_label = "Temperature (F)" if use_fahrenheit else "Temperature (C)"

    with plt.rc_context(DARK_STYLE):
        fig, axes = _render_panels(
            points, times, is_datetimes, temp_label, title, use_fahrenheit
        )
        _draw_schedule(axes, times, points, schedule)
        buffer = io.BytesIO()
        fig.savefig(buffer, format="png", dpi=DPI)
    plt.close(fig)
    return buffer.getvalue()


def _render_panels(
    points: list[dict],
    times: list,
    is_datetimes: bool,
    temp_label: str,
    title: str,
    use_fahrenheit: bool,
):
    """Build the four forecast panels; returns (fig, axes)."""
    fig, axes = plt.subplots(4, 1, sharex=True, figsize=FIGSIZE)
    fig.suptitle(title, fontsize=14)

    # Temperature panel.
    temp_times, temps = _series(
        times,
        [
            weather_forecast.convert_temp(p.get("temp_c"), use_fahrenheit)
            for p in points
        ],
    )
    axes[0].plot(temp_times, temps, marker="o", markersize=3, color=TEMP_COLOR)
    axes[0].set_ylabel(temp_label)
    axes[0].grid(alpha=0.3)

    # Humidity panel.
    _fill_panel(axes[1], times, [p.get("humidity_pct") for p in points], HUMIDITY_COLOR)
    axes[1].set_ylabel("Humidity (%)")
    axes[1].set_ylim(0, 105)
    axes[1].grid(alpha=0.3)

    # Cloud coverage panel.
    _fill_panel(axes[2], times, [p.get("cloud_pct") for p in points], CLOUD_COLOR)
    axes[2].set_ylabel("Cloud cover (%)")
    axes[2].set_ylim(0, 105)
    axes[2].grid(alpha=0.3)

    # Precipitation panel: rate bars + chance line on a secondary axis.
    precip = [p.get("precip_mm_per_hr") or 0.0 for p in points]
    bar_kwargs: dict = {"align": "center" if is_datetimes else "edge"}
    if is_datetimes and len(points) > 1:
        span = abs(times[1] - times[0]).total_seconds() / 86400.0
        bar_kwargs["width"] = max(span * 0.8, 0.001)
    axes[3].bar(times, precip, color=PRECIP_COLOR, alpha=0.8, **bar_kwargs)
    axes[3].set_ylabel("Precip rate (mm/hr)")
    axes[3].set_ylim(0, max(max(precip) * 1.2, 0.1))
    axes[3].grid(alpha=0.3)

    chance_axis = axes[3].twinx()
    chance_times, chance = _series(
        times, [p.get("precip_chance_pct") for p in points]
    )
    chance_axis.plot(chance_times, chance, color=CHANCE_COLOR, label="Precip chance (%)")
    chance_axis.set_ylabel("Precip chance (%)")
    chance_axis.set_ylim(0, 105)
    lines, labels = axes[3].get_legend_handles_labels()
    chance_lines, chance_labels = chance_axis.get_legend_handles_labels()
    axes[3].legend(lines + chance_lines, labels + chance_labels, loc="upper left")

    # Mark session start (time_offset 0) on every panel.
    session_start = _session_start(times, points)
    if session_start is not None:
        for axis in axes:
            axis.axvline(
                session_start, color=SESSION_START_COLOR, linestyle="--", linewidth=1
            )
        axes[0].annotate(
            "session start",
            xy=(session_start, axes[0].get_ylim()[1]),
            xytext=(6, 32),
            textcoords="offset points",
            fontsize=8,
            color=SESSION_START_COLOR,
        )

    if is_datetimes:
        axes[3].xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
        axes[3].xaxis.set_major_locator(mdates.AutoDateLocator())
        fig.autofmt_xdate(rotation=30)
    else:
        axes[3].set_xlabel("Minutes from session start")

    fig.tight_layout(rect=(0, 0, 1, 0.985))
    return fig, axes


def _draw_schedule(
    axes, times: list, points: list[dict], schedule: list[dict] | None
) -> None:
    """Shade each schedule segment across all panels, labeled on the top one."""
    if not schedule:
        return
    anchor = _session_start(times, points)
    if anchor is None:
        log.warning("cannot align schedule bands: no session-start anchor")
        return

    def to_x(minutes: float):
        if isinstance(anchor, datetime):
            return anchor + timedelta(minutes=minutes)
        return float(minutes)

    for segment in schedule:
        color = SEGMENT_COLORS.get(segment["label"], DEFAULT_SEGMENT_COLOR)
        x0 = to_x(segment["start_min"])
        x1 = to_x(segment["start_min"] + segment["length_min"])
        for axis in axes:
            axis.axvspan(x0, x1, color=color, alpha=0.13, zorder=0)
    top = axes[0]
    top_limit = top.get_ylim()[1]
    for index, segment in enumerate(schedule):
        color = SEGMENT_COLORS.get(segment["label"], DEFAULT_SEGMENT_COLOR)
        top.annotate(
            segment["label"],
            xy=(to_x(segment["start_min"]), top_limit),
            xytext=(4, 4 + 14 * (index % 2)),
            textcoords="offset points",
            fontsize=8,
            color=color,
        )


def _series(times: list, values: list):
    """Drop None values so matplotlib never chokes on sparse fields."""
    pairs = [(t, v) for t, v in zip(times, values) if v is not None]
    if not pairs:
        return [], []
    return [p[0] for p in pairs], [p[1] for p in pairs]


def _fill_panel(axis, times: list, values: list, color: str) -> None:
    """Plot a filled area series, tolerating missing values."""
    series_times, series_values = _series(times, values)
    if not series_times:
        return
    axis.fill_between(series_times, series_values, color=color, alpha=0.4)
    axis.plot(series_times, series_values, color=color)


def _session_start(times: list, points: list[dict]) -> object:
    """Plot coordinate of ``time_offset == 0`` (session start), if derivable."""
    if times and not isinstance(times[0], datetime):
        return 0  # minute-offset axis: session start is minute zero
    for time_value, point in zip(times, points):
        offset = point.get("minutes_from_start")
        if isinstance(time_value, datetime) and offset is not None:
            return time_value - timedelta(minutes=offset)
    return None
