# pyright: basic
"""
Tests for the weather_chart renderer: PNG output, timestamp and minute-offset
axes, and handling of sparse data.
"""

import io
import json
import os
import unittest
from datetime import datetime, timedelta

import matplotlib
import matplotlib.dates

matplotlib.use("Agg")
from matplotlib import pyplot as plt  # noqa: E402

from iracing_league_session_auditor.modules import weather_chart, weather_forecast

FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "weather_forecast.json"
)

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def fixture_points() -> list:
    with open(FIXTURE_PATH, encoding="utf-8") as handle:
        return weather_forecast.parse_forecast(json.load(handle))["points"]


class TestRenderForecastChart(unittest.TestCase):
    def test_renders_png_from_timestamped_points(self):
        png = weather_chart.render_forecast_chart(
            fixture_points(), title="Weather forecast - Lime Rock"
        )
        self.assertTrue(png.startswith(PNG_MAGIC))
        self.assertGreater(len(png), 10_000)  # a real chart, not a blank stub

    def test_renders_png_from_minute_offsets_without_timestamps(self):
        points = [
            {
                "minutes_from_start": offset,
                "timestamp": None,
                "temp_c": 20.0,
                "humidity_pct": 50.0,
                "cloud_pct": 40.0,
                "precip_mm_per_hr": 0.0,
                "precip_chance_pct": 10.0,
            }
            for offset in (-60, 0, 60, 120)
        ]
        png = weather_chart.render_forecast_chart(points, title="Offsets")
        self.assertTrue(png.startswith(PNG_MAGIC))

    def test_sparse_points_render(self):
        points = [
            {"minutes_from_start": 0, "timestamp": None, "temp_c": 22.0}
        ]
        png = weather_chart.render_forecast_chart(points, title="Sparse")
        self.assertTrue(png.startswith(PNG_MAGIC))

    def test_consolidated_panel_layout(self):
        # Two panels: temp (F left axis) + shared % axis for humidity/cloud +
        # offset C axis, and a precip panel with its chance axis.
        fig, axes = weather_chart._render_panels(
            fixture_points(),
            weather_chart._time_values(fixture_points()),
            True,
            "Layout",
            use_fahrenheit=True,
        )
        try:
            self.assertEqual(len(axes), 2)
            self.assertEqual(axes[0].get_ylabel(), "Temperature (F)")
            self.assertEqual(axes[1].get_ylabel(), "Precip rate (mm/hr)")
            ylabels = [axis.get_ylabel() for axis in fig.axes]
            self.assertIn("Humidity / cloud (%)", ylabels)
            self.assertIn("Temperature (C)", ylabels)
            self.assertIn("Precip chance (%)", ylabels)
        finally:
            plt.close(fig)

    def test_consolidated_panel_layout_metric_primary(self):
        # Celsius-primary sessions flip the temperature axes.
        fig, _ = weather_chart._render_panels(
            fixture_points(),
            weather_chart._time_values(fixture_points()),
            True,
            "Layout",
            use_fahrenheit=False,
        )
        try:
            ylabels = [axis.get_ylabel() for axis in fig.axes]
            self.assertIn("Temperature (C)", ylabels)
            self.assertIn("Temperature (F)", ylabels)
        finally:
            plt.close(fig)

    def test_empty_points_raise(self):
        with self.assertRaises(ValueError):
            weather_chart.render_forecast_chart([], title="Nothing")

    def test_dark_theme_renders_dark_background(self):
        png = weather_chart.render_forecast_chart(
            fixture_points(), title="Dark forecast"
        )
        image = plt.imread(io.BytesIO(png))
        # Sample the four figure corners, well clear of axes and text.
        height, width = image.shape[:2]
        corners = [
            image[0, 0],
            image[0, width - 1],
            image[height - 1, 0],
            image[height - 1, width - 1],
        ]
        for corner in corners:
            self.assertLess(corner[0] + corner[1] + corner[2], 0.5)

    def test_schedule_bands_render_on_timestamp_and_offset_axes(self):
        schedule = weather_forecast.session_schedule(
            {
                "warmup_length": 5,
                "practice_length": 20,
                "qualify_length": 15,
                "race_length": 30,
            }
        )
        for points in (
            fixture_points(),  # datetime axis with minutes_from_start offsets
            [
                {
                    "minutes_from_start": offset,
                    "timestamp": None,
                    "temp_c": 20.0,
                    "humidity_pct": 50.0,
                    "cloud_pct": 40.0,
                    "precip_mm_per_hr": 0.0,
                    "precip_chance_pct": 10.0,
                }
                for offset in (-10.0, 0.0, 15.0, 45.0, 70.0)
            ],  # minute-offset axis
        ):
            png = weather_chart.render_forecast_chart(
                points, title="Scheduled", schedule=schedule
            )
            self.assertTrue(png.startswith(PNG_MAGIC))

    def test_accelerated_forecast_bands_span_clock_time(self):
        # The forecast axis is wall-clock, so a 240-real-minute subsession at
        # 8x acceleration covers 1920 clock minutes; a band is capped at the
        # next subsession's start so acceleration can never overlap neighbours.
        base = datetime(2026, 5, 15, 11, 30)
        times = [base, base + timedelta(minutes=14520)]
        points = [
            {"timestamp": times[0], "minutes_from_start": 0, "temp_c": 20.0},
            {"timestamp": times[1], "minutes_from_start": 14520, "temp_c": 21.0},
        ]
        schedule = [
            {"label": "Practice", "start_min": 0.0, "length_min": 240.0},
            {"label": "Qualifying", "start_min": 500.0, "length_min": 240.0},
            {"label": "Feature", "start_min": 14400.0, "length_min": 240.0},
        ]
        fig, axes = plt.subplots(2, 1)
        try:
            weather_chart._draw_schedule(axes, times, points, schedule, clock_multiplier=8)
            widths_min = [r.get_width() * 1440 for r in axes[0].patches]
        finally:
            plt.close(fig)
        # Practice would run to 1920 but Quali starts at 500, so it caps there.
        self.assertAlmostEqual(widths_min[0], 500, places=1)
        # Qualifying is fully inside the forecast: full 240 * 8 = 1920 minutes.
        self.assertAlmostEqual(widths_min[1], 1920, places=1)
        # Feature would run to 14400 + 1920 = 16320, past the forecast end
        # (14520), so it is capped at the plotted maximum to keep the axis
        # from autoscaling into the data-less interval.
        self.assertAlmostEqual(widths_min[2], 120, places=1)
        feature_right = axes[0].patches[2].get_x() + axes[0].patches[2].get_width()
        self.assertAlmostEqual(
            feature_right,
            matplotlib.dates.date2num(base + timedelta(minutes=14520)),
            places=4,
        )

    def test_schedule_on_points_without_anchor_is_tolerated(self):
        # Points lacking both timestamp and minutes_from_start still render;
        # bands either align to the fallback zero anchor or are skipped.
        points = [{"temp_c": 20.0, "humidity_pct": 50.0}]
        png = weather_chart.render_forecast_chart(
            points,
            title="Unanchored",
            schedule=[{"label": "Race", "start_min": 0, "length_min": 30}],
        )
        self.assertTrue(png.startswith(PNG_MAGIC))



class TestRenderWeatherTimelineChart(unittest.TestCase):
    EVENTS = [
        {"event_type": 1, "start_min": -120.0, "label": "Partly Cloudy"},
        {"event_type": 6, "start_min": 23.0, "label": "Light Rain"},
        {"event_type": 1, "start_min": 38.0, "label": "Partly Cloudy"},
        {"event_type": 7, "start_min": 56.0, "label": "Moderate Rain"},
    ]

    def test_renders_png_from_events(self):
        png = weather_chart.render_weather_timeline_chart(
            self.EVENTS,
            "Weather timeline - Test",
            header="Temp 78\u00b0F / 25.6\u00b0C",
            schedule=[{"label": "Race", "start_min": 0, "length_min": 120}],
        )
        self.assertTrue(png.startswith(PNG_MAGIC))

    def test_empty_events_raises(self):
        with self.assertRaises(ValueError):
            weather_chart.render_weather_timeline_chart([], "title")

    def test_unknown_condition_still_renders(self):
        events = [{"event_type": 42, "start_min": 0.0, "label": "Event 42"}]
        png = weather_chart.render_weather_timeline_chart(events, "title")
        self.assertTrue(png.startswith(PNG_MAGIC))

    def test_crowded_schedule_labels_stagger_then_rotate(self):
        # Four labels each claiming ~13% of a 1000-minute axis, 6 minutes
        # apart: three rows absorb the first three, the fourth must rotate
        # instead of overprinting its neighbours.
        fig, axis = plt.subplots()
        axis.set_xlim(0, 1000)
        schedule = [
            {"label": "Consolation", "start_min": pos, "length_min": 6}
            for pos in (0, 6, 12, 18)
        ]
        weather_chart._label_schedule(axis, schedule, span=1000)
        rotations = sorted(t.get_rotation() for t in axis.texts)
        plt.close(fig)
        self.assertEqual(rotations, [0.0, 0.0, 0.0, 90.0])

    def test_consecutive_same_condition_events_merge_to_one_band(self):
        events = [
            {"event_type": 7, "start_min": 0.0, "label": "Moderate Rain"},
            {"event_type": 7, "start_min": 30.0, "label": "Moderate Rain"},
            {"event_type": 1, "start_min": 60.0, "label": "Partly Cloudy"},
        ]
        bands = weather_chart._condition_bands(events, 100.0)
        self.assertEqual(
            bands,
            [
                (0.0, 60.0, "Moderate Rain"),
                (60.0, 40.0, "Partly Cloudy"),
            ],
        )

    def test_clock_time_labels(self):
        self.assertEqual(weather_chart._clock_time(4.0, -120.0), "02:00")
        self.assertEqual(weather_chart._clock_time(4.0, 0.0), "04:00")
        self.assertEqual(weather_chart._clock_time(4.0, 1495.0), "04:55")
        self.assertEqual(weather_chart._clock_time(12.5, 0.0), "12:30")
        self.assertEqual(weather_chart._clock_time(23.0, 120.0), "01:00")

    def test_clock_time_advances_by_multiplier_per_timeline_minute(self):
        # Ground truth from a live 2x session: simulation clock at noon,
        # race subsession at timeline minute 1425 shows 11:30 AM (+47h30).
        self.assertEqual(weather_chart._clock_time(12.0, 1425.0, 2.0), "11:30")
        # Multiplier 1 is the plain clock: 11:30 + 1455 min -> 11:45 next day.
        self.assertEqual(weather_chart._clock_time(11.5, 1455.0, 1.0), "11:45")
        self.assertEqual(weather_chart._clock_time(12.0, 60.0, 2.5), "14:30")

    def test_clock_axis_renders(self):
        png = weather_chart.render_weather_timeline_chart(
            self.EVENTS,
            "Weather timeline - Clock",
            schedule=[{"label": "Race", "start_min": 0, "length_min": 120}],
            start_clock_hour=4.0,
            clock_multiplier=2.0,
        )
        self.assertTrue(png.startswith(PNG_MAGIC))

    def test_clock_ticks_land_on_round_clock_times(self):
        # 2x session starting at noon: whole-hour clock ticks are 30
        # timeline minutes apart and every tick reads HH:00.
        ticks = weather_chart._clock_ticks(12.0, 2.0, -120.0, 1615.0, 60)
        # -120 timeline min = clock 08:00, itself a whole hour.
        self.assertEqual(ticks[0], -120.0)
        self.assertAlmostEqual(ticks[1] - ticks[0], 30.0)
        self.assertTrue(ticks[-1] <= 1615.0)
        for tick in ticks:
            self.assertEqual(round(12.0 * 60 + tick * 2.0) % 60, 0)

    def test_clock_ticks_quarter_hour_and_half_hour_steps(self):
        quarter = weather_chart._clock_ticks(11.5, 1.0, 0.0, 120.0, 15)
        self.assertEqual(quarter, [0.0, 15.0, 30.0, 45.0, 60.0, 75.0, 90.0, 105.0, 120.0])
        half = weather_chart._clock_ticks(12.0, 1.0, 0.0, 90.0, 30)
        self.assertEqual(half, [0.0, 30.0, 60.0, 90.0])

    def test_annotated_schedule_caps_only_off_tick_starts(self):
        schedule = [
            {"label": "Practice", "start_min": 0.0, "length_min": 50},
            # 11:30 + 37 min = 12:07, off the quarter-hour grid.
            {"label": "Race", "start_min": 37.0, "length_min": 25},
            # 11:30 + 45 min = 12:15, exactly on a tick.
            {"label": "Warmup", "start_min": 45.0, "length_min": 10},
        ]
        annotated = weather_chart._annotated_schedule(schedule, 11.5, 1.0)
        self.assertNotIn("text", annotated[0])
        self.assertEqual(annotated[1]["text"], "Race 12:07")
        self.assertEqual(annotated[1]["label"], "Race")
        self.assertNotIn("text", annotated[2])

    def test_schedule_labels_convert_anchor_to_expected_clock_times(self):
        # Session starts 11:30; the real 24h heat payload's subsession
        # offsets must resolve to the exact wall-clock times the track
        # actually runs them - off the quarter-hour grid, so annotated.
        anchor = datetime(2026, 5, 15, 11, 30)
        schedule = [
            {"label": "Qualifying", "start_min": 850, "length_min": 120},
            {"label": "Heats", "start_min": 980, "length_min": 240},
            {"label": "Warmup", "start_min": 1235, "length_min": 5},
            {"label": "Feature", "start_min": 1250, "length_min": 240},
        ]
        self.assertEqual(
            weather_chart._schedule_labels(anchor, schedule),
            [
                "Qualifying 01:40",
                "Heats 03:50",
                "Warmup 08:05",
                "Feature 08:20",
            ],
        )

    def test_schedule_labels_omit_time_on_quarter_hour_and_minute_axis(self):
        # A start on the quarter-hour grid reads off the axis (bare label);
        # a minute-offset anchor has no wall clock, so labels stay bare.
        anchor = datetime(2026, 5, 15, 11, 30)
        schedule = [
            {"label": "Race", "start_min": 900, "length_min": 20},  # 13:00
            {"label": "Warmup", "start_min": 885, "length_min": 5},  # 12:45
        ]
        self.assertEqual(
            weather_chart._schedule_labels(anchor, schedule),
            ["Race", "Warmup"],
        )
        self.assertEqual(
            weather_chart._schedule_labels(0, schedule),
            ["Race", "Warmup"],
        )

    def test_clock_axis_widens_major_step_for_multi_day_span(self):
        # A ~10-day forecast would put 240 hourly labels on the axis; the
        # axis must coarsen to at most _MAX_MAJOR_TICKS and date-stamp them.
        times = [datetime(2026, 5, 15, 5, 30), datetime(2026, 5, 25, 13, 30)]
        fig, axis = plt.subplots()
        try:
            weather_chart._apply_round_clock_axis(fig, axis, times)
            majors = list(axis.get_xticks())
            labels = [t.get_text() for t in axis.get_xticklabels()]
        finally:
            plt.close(fig)
        self.assertGreater(len(majors), 1)
        self.assertLessEqual(len(majors), weather_chart._MAX_MAJOR_TICKS)
        self.assertTrue(all(b > a for a, b in zip(majors, majors[1:])))
        # Every major carries a calendar date once the span runs past a day.
        for label in labels:
            self.assertRegex(label, r"[A-Z][a-z]{2} \d{2}\n\d{2}:\d{2}")

    def test_clock_axis_single_line_below_one_day(self):
        # A sub-day span keeps bare HH:MM labels - no date, whole-hour majors.
        times = [datetime(2026, 5, 15, 11, 30), datetime(2026, 5, 16, 8, 30)]
        fig, axis = plt.subplots()
        try:
            weather_chart._apply_round_clock_axis(fig, axis, times)
            labels = [t.get_text() for t in axis.get_xticklabels()]
        finally:
            plt.close(fig)
        self.assertGreater(len(labels), 1)
        for label in labels:
            self.assertNotIn("\n", label)
            self.assertRegex(label, r"\d{2}:\d{2}")

    def test_schedule_labels_show_date_for_long_spans(self):
        # A subsession days apart cannot be pinned by HH:MM alone; show_date
        # captions each band with its calendar date and time.
        anchor = datetime(2026, 5, 15, 11, 30)
        schedule = [
            {"label": "Practice", "start_min": 0, "length_min": 240},
            {"label": "Feature", "start_min": 13920, "length_min": 240},
        ]
        self.assertEqual(
            weather_chart._schedule_labels(anchor, schedule, show_date=True),
            ["Practice May 15 11:30", "Feature May 25 03:30"],
        )

    def test_rotated_clock_axis_renders(self):
        # 2x over ~27 timeline hours: >20 whole-hour clock labels force
        # rotated ticks; must still render.
        png = weather_chart.render_weather_timeline_chart(
            [{"event_type": 1, "start_min": 0.0, "label": "Partly Cloudy"},
             {"event_type": 7, "start_min": 1600.0, "label": "Moderate Rain"}],
            "Weather timeline - Long",
            schedule=[{"label": "Race", "start_min": 1425.0, "length_min": 25}],
            start_clock_hour=12.0,
            clock_multiplier=2.0,
        )
        self.assertTrue(png.startswith(PNG_MAGIC))


if __name__ == "__main__":
    unittest.main()
