"""
Render a weather forecast timeline as a PNG image.

Produces a two-panel chart sharing a single time axis, built from the
normalized points of ``weather_forecast.parse_forecast``. The top panel
combines temperature (both Celsius and Fahrenheit on separate axes) with
humidity and cloud cover on a shared percent axis; the bottom panel shows
precipitation rate and chance. The output is PNG bytes ready to attach to a
Discord message.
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

FIGSIZE = (10, 7)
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

# Both temperature scales sit left of the plot (the secondary one outside the
# primary), so only the vertical band for the title is reserved.
_LAYOUT_RECT = (0, 0, 1, 0.985)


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

    with plt.rc_context(DARK_STYLE):
        fig, axes = _render_panels(points, times, is_datetimes, title, use_fahrenheit)
        _draw_schedule(axes, times, points, schedule)
        buffer = io.BytesIO()
        fig.savefig(buffer, format="png", dpi=DPI)
    plt.close(fig)
    return buffer.getvalue()


def _render_panels(
    points: list[dict],
    times: list,
    is_datetimes: bool,
    title: str,
    use_fahrenheit: bool,
):
    """Build the temperature/percent and precipitation panels; returns (fig, axes)."""
    fig, axes = plt.subplots(2, 1, sharex=True, figsize=FIGSIZE)
    fig.suptitle(title, fontsize=14)
    temp_axis, precip_axis = axes

    # Top panel: temperature on the left axis in the session's native unit,
    # the other temperature unit on an offset axis, humidity and cloud on a
    # shared percent axis.
    temps = [
        weather_forecast.convert_temp(p.get("temp_c"), use_fahrenheit)
        for p in points
    ]
    temp_times, temp_values = _series(times, temps)
    primary_unit = "F" if use_fahrenheit else "C"
    temp_axis.plot(
        temp_times,
        temp_values,
        marker="o",
        markersize=3,
        color=TEMP_COLOR,
        label=f"Temperature ({primary_unit})",
    )
    temp_axis.set_ylabel(f"Temperature ({primary_unit})", color=TEMP_COLOR)
    temp_axis.tick_params(axis="y", colors=TEMP_COLOR)
    temp_axis.grid(alpha=0.3)

    percent_axis = temp_axis.twinx()
    _fill_panel(
        percent_axis,
        times,
        [p.get("humidity_pct") for p in points],
        HUMIDITY_COLOR,
        label="Humidity (%)",
    )
    _fill_panel(
        percent_axis,
        times,
        [p.get("cloud_pct") for p in points],
        CLOUD_COLOR,
        label="Cloud cover (%)",
    )
    percent_axis.set_ylabel("Humidity / cloud (%)")
    percent_axis.set_ylim(0, 105)

    _add_other_temp_unit(fig, temp_axis, percent_axis, use_fahrenheit)

    # Draw temperature above the twin-axis fills instead of buried under them.
    temp_axis.set_zorder(percent_axis.get_zorder() + 1)
    temp_axis.patch.set_visible(False)
    temp_lines, temp_labels = temp_axis.get_legend_handles_labels()
    percent_lines, percent_labels = percent_axis.get_legend_handles_labels()
    temp_axis.legend(
        temp_lines + percent_lines,
        temp_labels + percent_labels,
        loc="lower right",
    )

    # Bottom panel: precip rate bars + chance line on a secondary axis.
    precip = [p.get("precip_mm_per_hr") or 0.0 for p in points]
    bar_kwargs: dict = {"align": "center" if is_datetimes else "edge"}
    if is_datetimes and len(points) > 1:
        span = abs(times[1] - times[0]).total_seconds() / 86400.0
        bar_kwargs["width"] = max(span * 0.8, 0.001)
    precip_axis.bar(times, precip, color=PRECIP_COLOR, alpha=0.8, **bar_kwargs)
    precip_axis.set_ylabel("Precip rate (mm/hr)")
    precip_axis.set_ylim(0, max(max(precip) * 1.2, 0.1))
    precip_axis.grid(alpha=0.3)

    chance_axis = precip_axis.twinx()
    chance_times, chance = _series(
        times, [p.get("precip_chance_pct") for p in points]
    )
    chance_axis.plot(chance_times, chance, color=CHANCE_COLOR, label="Precip chance (%)")
    chance_axis.set_ylabel("Precip chance (%)")
    chance_axis.set_ylim(0, 105)
    lines, labels = precip_axis.get_legend_handles_labels()
    chance_lines, chance_labels = chance_axis.get_legend_handles_labels()
    precip_axis.legend(lines + chance_lines, labels + chance_labels, loc="upper left")

    # Mark session start (time_offset 0) on every panel.
    session_start = _session_start(times, points)
    if session_start is not None:
        for axis in (temp_axis, percent_axis, precip_axis, chance_axis):
            axis.axvline(
                session_start, color=SESSION_START_COLOR, linestyle="--", linewidth=1
            )
        temp_axis.annotate(
            "session start",
            xy=(session_start, temp_axis.get_ylim()[1]),
            xytext=(6, 32),
            textcoords="offset points",
            fontsize=8,
            color=SESSION_START_COLOR,
        )

    if is_datetimes:
        precip_axis.xaxis.set_major_formatter(mdates.DateFormatter("%H:%M"))
        precip_axis.xaxis.set_major_locator(mdates.AutoDateLocator())
        fig.autofmt_xdate(rotation=30)
    else:
        precip_axis.set_xlabel("Minutes from session start")

    fig.tight_layout(rect=_LAYOUT_RECT)
    return fig, axes


def _add_other_temp_unit(
    fig, temp_axis, percent_axis, use_fahrenheit: bool
) -> None:
    """Add a temperature axis in the unit the left axis does not show."""
    other_axis = temp_axis.twinx()
    lower, upper = temp_axis.get_ylim()
    if use_fahrenheit:  # primary axis is F; offset axis shows C
        other_axis.set_ylim((lower - 32) * 5 / 9, (upper - 32) * 5 / 9)
        other_label = "Temperature (C)"
    else:  # primary axis is C; offset axis shows F
        other_axis.set_ylim(lower * 9 / 5 + 32, upper * 9 / 5 + 32)
        other_label = "Temperature (F)"
    other_axis.yaxis.set_ticks_position("left")
    other_axis.yaxis.set_label_position("left")
    other_axis.spines["right"].set_visible(False)
    other_axis.spines["left"].set_position(("outward", 46))
    other_axis.spines["left"].set_color(TEMP_COLOR)
    other_axis.set_ylabel(other_label, color=TEMP_COLOR, labelpad=8)
    other_axis.tick_params(axis="y", colors=TEMP_COLOR)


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


def _fill_panel(
    axis, times: list, values: list, color: str, label: str | None = None
) -> None:
    """Plot a filled area series, tolerating missing values."""
    series_times, series_values = _series(times, values)
    if not series_times:
        return
    axis.fill_between(series_times, series_values, color=color, alpha=0.4)
    axis.plot(series_times, series_values, color=color, label=label)


def _session_start(times: list, points: list[dict]) -> object:
    """Plot coordinate of ``time_offset == 0`` (session start), if derivable."""
    if times and not isinstance(times[0], datetime):
        return 0  # minute-offset axis: session start is minute zero
    for time_value, point in zip(times, points):
        offset = point.get("minutes_from_start")
        if isinstance(time_value, datetime) and offset is not None:
            return time_value - timedelta(minutes=offset)
    return None
