"""
Render weather timelines as PNG images.

Two chart shapes share this module's dark theme and schedule bands:

- ``render_forecast_chart``: two panels sharing a time axis built from the
  normalized points of ``weather_forecast.parse_forecast`` - temperature
  (both Celsius and Fahrenheit on separate axes) with humidity and cloud
  cover on a shared percent axis, then precipitation rate and chance.
- ``render_weather_timeline_chart``: the condition-strip chart for
  session-configured event timelines (no value forecast exists).

The output is PNG bytes ready to attach to a Discord message.
"""

import io
import logging
import math
from datetime import datetime, timedelta

import matplotlib

matplotlib.use("Agg")  # headless rendering; must precede pyplot import

from matplotlib import dates as mdates  # noqa: E402
from matplotlib import pyplot as plt  # noqa: E402
from matplotlib.patches import Patch  # noqa: E402
from matplotlib.dates import num2date  # noqa: E402
from matplotlib.ticker import FuncFormatter  # noqa: E402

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


# Condition band colors for event-timeline charts, keyed by the labels from
# weather_forecast.EVENT_TYPE_LABELS; unknown conditions fall back to gray.
CONDITION_COLORS = {
    "Clear": "#e8c46b",
    "Partly Cloudy": "#a8b3c4",
    "Mostly Cloudy": "#78829a",
    "Overcast": "#565f73",
    "Light Fog": "#c8d0e0",
    "Heavy Fog": "#e8ecf4",
    "Light Rain": "#8fd0f0",
    "Moderate Rain": "#4f97d6",
    "Heavy Rain": "#2f5fa8",
    "Spotty Rain": "#7bc86c",
}
DEFAULT_CONDITION_COLOR = "#8892b0"

# The condition strip needs far less vertical room than the two value panels.
TIMELINE_FIGSIZE = (10, 3.4)

# Both temperature scales sit left of the plot (the secondary one outside the
# primary), so only the vertical band for the title is reserved.
_LAYOUT_RECT = (0, 0, 1, 0.985)


def render_weather_timeline_chart(
    events: list[dict],
    title: str,
    header: str | None = None,
    schedule: list[dict] | None = None,
    start_clock_hour: float | None = None,
    clock_multiplier: float = 1.0,
) -> bytes:
    """
    Render a session weather event timeline as a PNG.

    ``events`` are the normalized entries from
    ``weather_forecast.parse_event_timeline``: each event's condition holds
    from its ``start_min`` (minutes from session start) until the next
    event. The body is one horizontal strip of colored condition bands with
    labeled subsession bands behind it; ``header`` (the session's constant
    temperature/humidity) is printed above the strip. With
    ``start_clock_hour`` set, the axis is labeled in 24-hour time of day
    (the simulation clock, advancing ``clock_multiplier`` minutes per
    timeline minute): major ticks only ever land on whole or half clock
    hours, minor ticks on quarter hours, and subsession starts that fall
    between ticks carry their exact clock time in the label. The legend
    moves below the plot; without the clock, the axis stays in minutes
    from session start.
    """
    if not events:
        raise ValueError("cannot render a weather timeline with no events")

    schedule = schedule or []
    x_min = min(event["start_min"] for event in events)
    x_max = max(
        [events[-1]["start_min"]]
        + [seg["start_min"] + seg["length_min"] for seg in schedule]
        + [events[-1]["start_min"] + 30]
    )
    span = (x_max - x_min) or 1.0

    with plt.rc_context(DARK_STYLE):
        fig, axis = plt.subplots(figsize=TIMELINE_FIGSIZE)
        fig.suptitle(title, fontsize=14)
        if header:
            fig.text(0.5, 0.845, header, ha="center", fontsize=11, color="#c9cedb")
        majors: list[float] = []
        tick_rotation = 0
        if start_clock_hour is None:
            bottom = 0.16
        else:
            # Major ticks land on whole or half hours of the simulation
            # clock (step_minutes / multiplier apart on the timeline);
            # whole hours take over once half-hour labels would crowd.
            span_clock_min = (x_max - x_min) * clock_multiplier
            major_step = 30 if span_clock_min <= 600.0 else 60
            majors = _clock_ticks(
                start_clock_hour, clock_multiplier, x_min, x_max, major_step
            )
            tick_rotation = 90 if len(majors) > 20 else 0
            bottom = 0.38 if tick_rotation else 0.30
        fig.subplots_adjust(top=0.74, bottom=bottom, left=0.03, right=0.985)

        if start_clock_hour is not None:
            schedule = _annotated_schedule(schedule, start_clock_hour, clock_multiplier)

        for segment in schedule:
            color = SEGMENT_COLORS.get(segment["label"], DEFAULT_SEGMENT_COLOR)
            axis.axvspan(
                segment["start_min"],
                segment["start_min"] + segment["length_min"],
                color=color,
                alpha=0.10,
                zorder=0,
            )
        _label_schedule(axis, schedule, span)

        for start, width, label in _condition_bands(events, x_max):
            axis.broken_barh(
                [(start, width)],
                (0, 1),
                facecolors=CONDITION_COLORS.get(label, DEFAULT_CONDITION_COLOR),
                edgecolor="#14161d",
                alpha=0.92,
            )
            # Only label a band when the words actually fit inside it;
            # ~0.7% of the span per character at fontsize 9.
            if width >= (len(label) + 1) * 0.007 * span:
                axis.text(
                    start + width / 2,
                    0.5,
                    label,
                    ha="center",
                    va="center",
                    fontsize=9,
                    color="#14161d",
                )

        if x_min < 0 <= x_max:
            axis.axvline(0, color=SESSION_START_COLOR, linestyle="--", linewidth=1)

        seen_labels = []
        for _, _, label in _condition_bands(events, x_max):
            if label not in seen_labels:
                seen_labels.append(label)
        if start_clock_hour is None:
            legend_kwargs = {"loc": "lower right"}
        else:
            # Time-of-day ticks are self-describing, so the legend can live
            # below the plot instead of risking overlap with the subsession
            # labels that occupy the top of the axes.
            if tick_rotation:
                # Vertical tick labels form a tall band; pin the legend to
                # the figure bottom so it sits under them, not inside them.
                legend_kwargs = {
                    "loc": "upper center",
                    "bbox_to_anchor": (0.5, 0.22),
                    "bbox_transform": fig.transFigure,
                }
            else:
                legend_kwargs = {
                    "loc": "upper center",
                    "bbox_to_anchor": (0.5, -0.10),
                }
        axis.legend(
            handles=[
                Patch(
                    facecolor=CONDITION_COLORS.get(label, DEFAULT_CONDITION_COLOR),
                    label=label,
                )
                for label in seen_labels
            ],
            ncol=min(len(seen_labels), 4),
            framealpha=0.6,
            fontsize=8,
            borderpad=0.3,
            **legend_kwargs,
        )

        axis.set_xlim(x_min, x_max)
        axis.set_ylim(-0.35, 2.05)
        axis.set_yticks([])
        if start_clock_hour is None:
            axis.set_xlabel("minutes from session start")
        else:
            axis.set_xticks(majors)
            axis.set_xticks(
                _clock_ticks(start_clock_hour, clock_multiplier, x_min, x_max, 15),
                minor=True,
            )
            axis.tick_params(axis="x", which="minor", length=3)
            plt.setp(axis.get_xticklabels(), rotation=tick_rotation, ha="center")
            axis.xaxis.set_major_formatter(
                FuncFormatter(
                    lambda value, _tick: _clock_time(
                        start_clock_hour, value, clock_multiplier
                    )
                )
            )

        buffer = io.BytesIO()
        fig.savefig(buffer, format="png", dpi=DPI)
    plt.close(fig)
    return buffer.getvalue()


def _clock_time(start_hour: float, minutes: float, multiplier: float = 1.0) -> str:
    """
    24-hour clock label ``HH:MM`` at ``minutes`` on the timeline, where the
    simulation clock advances ``multiplier`` minutes per timeline minute
    from a ``start_hour`` start.
    """
    total = int(round(start_hour * 60.0 + minutes * multiplier)) % (24 * 60)
    return f"{total // 60:02d}:{total % 60:02d}"


def _clock_ticks(
    start_hour: float,
    multiplier: float,
    x_min: float,
    x_max: float,
    step_clock_min: int,
) -> list[float]:
    """
    Timeline-minute positions where the simulation clock reads a round
    time: every ``step_clock_min`` minutes of clock (whole, half, or
    quarter hour), which are ``step_clock_min / multiplier`` apart on the
    timeline.
    """
    start_min = start_hour * 60.0
    clock_lo = start_min + x_min * multiplier
    clock_hi = start_min + x_max * multiplier
    first = math.ceil(clock_lo / step_clock_min) * step_clock_min
    return [
        (clock - start_min) / multiplier
        for clock in range(first, math.floor(clock_hi) + 1, step_clock_min)
    ]


def _annotated_schedule(
    schedule: list[dict], start_hour: float, multiplier: float
) -> list[dict]:
    """
    Caption each subsession whose start lands between quarter-hour clock
    ticks with its exact time (``Label HH:MM``); starts that sit on a tick
    read straight off the axis and keep the bare label.
    """
    annotated = []
    for segment in schedule:
        clock_min = start_hour * 60.0 + segment["start_min"] * multiplier
        if round(clock_min) % 15 != 0:
            exact = _clock_time(start_hour, segment["start_min"], multiplier)
            segment = {**segment, "text": f"{segment['label']} {exact}"}
        annotated.append(segment)
    return annotated




# Round clock-tick intervals in clock minutes, each a whole multiple of an
# hour (or day) so ticks always land on a readable time of day.
_CLOCK_TICK_STEPS: tuple[int, ...] = (15, 30, 60, 120, 180, 360, 720, 1440, 2880)
_MAX_MAJOR_TICKS = 30  # rotated whole/half-hour labels stay readable to ~30
_MAX_MINOR_TICKS = 120


def _pick_tick_step(span_min: float, max_ticks: int) -> int:
    """Smallest round step (clock minutes) that yields at most ``max_ticks``."""
    for step in _CLOCK_TICK_STEPS:
        if span_min / step <= max_ticks:
            return step
    return _CLOCK_TICK_STEPS[-1]


def _apply_round_clock_axis(fig, axis, times: list) -> None:
    """
    Label the shared time axis on round clock times. The major-tick interval
    widens with the span - whole/half hours for short sessions, 6/12/24-hourly
    for multi-day ones - so a ten-day forecast stays legible; minor ticks stay
    one or more steps finer. Labels carry the calendar date once the span runs
    past about a day, and rotate when they would crowd.
    """
    span_min = (times[-1] - times[0]).total_seconds() / 60.0
    major_step = _pick_tick_step(span_min, _MAX_MAJOR_TICKS)
    minor_step = _pick_tick_step(span_min, _MAX_MINOR_TICKS)
    if minor_step >= major_step:
        minor_step = _CLOCK_TICK_STEPS[max(0, _CLOCK_TICK_STEPS.index(major_step) - 1)]

    def _ticks(step: int) -> list:
        base = times[0].replace(hour=0, minute=0, second=0, microsecond=0)
        first = math.ceil(((times[0] - base).total_seconds() / 60.0) / step - 1e-9)
        stamp = base + timedelta(minutes=first * step)
        out: list = []
        while stamp <= times[-1]:
            out.append(stamp)
            stamp += timedelta(minutes=step)
        return out

    axis.set_xticks(_ticks(major_step))
    axis.set_xticks(_ticks(minor_step), minor=True)
    axis.tick_params(axis="x", which="minor", length=3)
    multi_day = span_min > 36 * 60.0
    fmt = "%b %d\n%H:%M" if multi_day else "%H:%M"
    axis.xaxis.set_major_formatter(
        FuncFormatter(lambda value, _tick: num2date(value).strftime(fmt))
    )
    rotated = multi_day or len(axis.get_xticks()) > 20
    plt.setp(axis.get_xticklabels(), rotation=90 if rotated else 0, ha="center")
    if rotated:
        fig.subplots_adjust(bottom=0.32 if multi_day else 0.26)


def _condition_bands(
    events: list[dict], x_max: float
) -> list[tuple[float, float, str]]:
    """``(start, width, label)`` runs; consecutive same-condition events merge."""
    bands: list[tuple[float, float, str]] = []
    for index, event in enumerate(events):
        start = event["start_min"]
        end = events[index + 1]["start_min"] if index + 1 < len(events) else x_max
        if end <= start:
            continue
        if bands and bands[-1][2] == event["label"]:
            previous_start, _, previous_label = bands[-1]
            bands[-1] = (previous_start, end - previous_start, previous_label)
        else:
            bands.append((start, end - start, event["label"]))
    return bands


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
    clock_multiplier: float = 1.0,
) -> bytes:
    """
    Render the forecast timeline and return PNG bytes.

    ``points`` are the normalized dicts from ``weather_forecast``; fields that
    are ``None`` are simply omitted from their panel. ``schedule`` segments
    from ``weather_forecast.session_schedule`` are drawn as labeled bands
    aligned to session start. ``clock_multiplier`` is the session's time
    acceleration: the forecast axis is wall-clock, so a subsession of
    ``length_min`` real minutes spans ``length_min * clock_multiplier`` minutes
    on it.
    """
    if not points:
        raise ValueError("cannot render a chart with no forecast points")

    times = _time_values(points)
    is_datetimes = isinstance(times[0], datetime)

    with plt.rc_context(DARK_STYLE):
        fig, axes = _render_panels(points, times, is_datetimes, title, use_fahrenheit)
        _draw_schedule(axes, times, points, schedule, clock_multiplier)
        if is_datetimes:
            _apply_round_clock_axis(fig, axes[1], times)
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


_LABEL_ROW_Y = (1.95, 1.57, 1.19)


def _label_schedule(axis, schedule: list[dict], span: float) -> None:
    """
    Segment names above the condition strip, centered on each segment.

    A segment's text is placed on the topmost label row whose already-placed
    names it would not overlap (names in a compressed axis, like heats in a
    long endurance timeline, otherwise print on top of each other); segments
    still colliding after every row get a vertical label instead. A thin
    stem connects each name down to its band.
    """
    # Approximate rendered label width: ~0.47% of the span per character.
    rows: list[list[tuple[float, float]]] = [[] for _ in _LABEL_ROW_Y]
    for segment in schedule:
        center = segment["start_min"] + segment["length_min"] / 2
        # Annotated starts ("Race 11:37") print wider than the bare label.
        text = segment.get("text", segment["label"])
        half = (len(text) + 2) * 0.0047 * span / 2
        color = SEGMENT_COLORS.get(segment["label"], DEFAULT_SEGMENT_COLOR)
        row = next(
            (
                index
                for index, placed in enumerate(rows)
                if all(
                    center + half < left or center - half > right
                    for left, right in placed
                )
            ),
            None,
        )
        if row is None:
            axis.text(
                center,
                1.05,
                text,
                ha="center",
                va="bottom",
                fontsize=8,
                color=color,
                rotation=90,
                zorder=1.5,
            )
            continue
        rows[row].append((center - half, center + half))
        y = _LABEL_ROW_Y[row]
        axis.plot(
            [center, center],
            [1.05, y - 0.02],
            color=color,
            linewidth=0.8,
            alpha=0.7,
            zorder=1.5,
        )
        axis.text(
            center,
            y,
            text,
            ha="center",
            va="top",
            fontsize=8,
            color=color,
            zorder=1.5,
        )


def _draw_schedule(
    axes,
    times: list,
    points: list[dict],
    schedule: list[dict] | None,
    clock_multiplier: float = 1.0,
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

    ordered = sorted(schedule, key=lambda segment: segment["start_min"])
    # The axis only covers the forecast window; a band that runs past the
    # last plotted point must not drag the autoscaled limits out into the
    # data-less interval after the forecast ends.
    data_max: float | None = None
    if times:
        if isinstance(anchor, datetime):
            data_max = (max(times) - anchor).total_seconds() / 60
        else:
            data_max = float(max(times))
    for index, segment in enumerate(ordered):
        color = SEGMENT_COLORS.get(segment["label"], DEFAULT_SEGMENT_COLOR)
        start = segment["start_min"]
        # The forecast axis is wall-clock, so a subsession that lasts
        # ``length_min`` real minutes covers ``length_min * clock_multiplier``
        # minutes of it. Bound the band by the next subsession's start so
        # acceleration can never make adjacent bands overlap.
        span = segment["length_min"] * clock_multiplier
        if index + 1 < len(ordered):
            span = min(span, ordered[index + 1]["start_min"] - start)
        if data_max is not None:
            span = min(span, data_max - start)
        x0 = to_x(start)
        x1 = to_x(start + max(span, 0))
        for axis in axes:
            axis.axvspan(x0, x1, color=color, alpha=0.13, zorder=0)
    top = axes[0]
    top_limit = top.get_ylim()[1]
    # When the axis spans more than a day its labels carry the calendar
    # date, so the band captions must too - a bare HH:MM is otherwise
    # ambiguous about which day the subsession runs.
    multi_day = isinstance(anchor, datetime) and bool(times) and (
        times[-1] - times[0] > timedelta(hours=36)
    )
    labels = _schedule_labels(anchor, ordered, multi_day)
    for index, (segment, label) in enumerate(zip(ordered, labels)):
        color = SEGMENT_COLORS.get(segment["label"], DEFAULT_SEGMENT_COLOR)
        top.annotate(
            label,
            xy=(to_x(segment["start_min"]), top_limit),
            xytext=(4, 4 + 14 * (index % 2)),
            textcoords="offset points",
            fontsize=8,
            color=color,
        )


def _schedule_labels(anchor, schedule: list[dict], show_date: bool = False) -> list[str]:
    """
    Display text for each schedule band.

    With a real wall-clock (``datetime``) anchor, a subsession whose start
    falls between the quarter-hour axis ticks is captioned with its exact
    time (``Label HH:MM``); starts that land on a tick read straight off the
    axis and keep the bare label. When ``show_date`` is set (spans longer than
    a day, where the quarter-hour grid no longer resolves an unambiguous time)
    every band instead carries its exact date and time (``Label Mon DD HH:MM``).
    A minute-offset anchor carries no time of day, so every label stays bare.
    """
    labels: list[str] = []
    for segment in schedule:
        label = segment["label"]
        if isinstance(anchor, datetime):
            start = anchor + timedelta(minutes=segment["start_min"])
            if show_date:
                label = f"{label} {start:%b %d %H:%M}"
            elif start.second != 0 or start.minute % 15 != 0:
                label = f"{label} {start:%H:%M}"
        labels.append(label)
    return labels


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
