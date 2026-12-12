# pyright: basic
"""
Tests for the weather_chart renderer: PNG output, timestamp and minute-offset
axes, and handling of sparse data.
"""

import json
import os
import unittest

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

    def test_fahrenheit_axis_labels(self):
        # Fahrenheit rendering must not crash and must convert values.
        png = weather_chart.render_forecast_chart(
            fixture_points(), title="F", use_fahrenheit=True
        )
        self.assertTrue(png.startswith(PNG_MAGIC))

    def test_empty_points_raise(self):
        with self.assertRaises(ValueError):
            weather_chart.render_forecast_chart([], title="Nothing")


if __name__ == "__main__":
    unittest.main()
