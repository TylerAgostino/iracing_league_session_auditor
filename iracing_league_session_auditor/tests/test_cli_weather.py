"""Tests for the inline weather forecast image gating and rendering."""

import json
import os
import tempfile
import unittest
from unittest.mock import patch

from ..cli import WEATHER_DEBUG_DIR_ENV, build_weather_image, weather_image_enabled


class TestWeatherImageEnabled(unittest.TestCase):
    """POST_WEATHER_IMAGE gates the forecast image globally."""

    def test_default_is_enabled(self) -> None:
        with patch.dict("os.environ", {}, clear=True):
            self.assertTrue(weather_image_enabled())

    def test_disable_values_turn_it_off(self) -> None:
        for value in ("false", "False", "0", "no", "off", " FALSE "):
            with self.subTest(value=value):
                with patch.dict("os.environ", {"POST_WEATHER_IMAGE": value}):
                    self.assertFalse(weather_image_enabled())

    def test_other_values_keep_it_on(self) -> None:
        with patch.dict("os.environ", {"POST_WEATHER_IMAGE": "true"}):
            self.assertTrue(weather_image_enabled())


SESSION = {
    "session_desc": "Test Race",
    "weather": {"weather_url": "https://example.test/forecast.json", "temp_units": 0},
}


class TestBuildWeatherImage(unittest.TestCase):
    def test_missing_weather_block_returns_none(self) -> None:
        self.assertIsNone(build_weather_image({"session_desc": "no weather"}))

    def test_empty_forecast_returns_none(self) -> None:
        with patch(
            "iracing_league_session_auditor.cli.weather_forecast.fetch_forecast",
            return_value={"points": [], "errors": ["fetch failed"]},
        ):
            self.assertIsNone(build_weather_image(SESSION))

    def test_render_failure_returns_none(self) -> None:
        """A chart failure must not propagate: weather never breaks the audit."""
        with patch(
            "iracing_league_session_auditor.cli.weather_forecast.fetch_forecast",
            return_value={"points": [{"temp_c": 20.0}], "errors": []},
        ), patch(
            "iracing_league_session_auditor.cli.weather_chart.render_forecast_chart",
            side_effect=RuntimeError("boom"),
        ):
            self.assertIsNone(build_weather_image(SESSION))

    def test_success_returns_png_bytes_with_session_title(self) -> None:
        points = [{"temp_c": 20.0}]
        with patch(
            "iracing_league_session_auditor.cli.weather_forecast.fetch_forecast",
            return_value={"points": points, "errors": []},
        ) as fetch, patch(
            "iracing_league_session_auditor.cli.weather_chart.render_forecast_chart",
            return_value=b"png",
        ) as render:
            result = build_weather_image(SESSION)

        self.assertEqual(result, b"png")
        fetch.assert_called_once_with("https://example.test/forecast.json")
        _, kwargs = render.call_args
        self.assertIn("Test Race", kwargs["title"])
        self.assertTrue(kwargs["use_fahrenheit"])


DEBUG_SESSION = {
    "session_id": 42,
    "session_desc": "Debug Race",
    "launch_at": "2026-12-13T01:30:00Z",
    "weather": {
        "weather_url": "https://example.test/forecast.json?sig=x",
        "simulated_time_multiplier": 2,
        "simulated_time_offsets": [85, 115, 175],
    },
}

DEBUG_POINTS = [
    {
        "minutes_from_start": 0.0,
        "timestamp": "2026-12-13T01:30:00",
        "time_of_day": 9.5,
        "is_sun_up": True,
        "affects_session": False,
    }
]


def _build_with_forecast(session, env):
    with patch.dict("os.environ", env, clear=True), patch(
        "iracing_league_session_auditor.cli.weather_forecast.fetch_forecast",
        return_value={"points": DEBUG_POINTS, "errors": []},
    ), patch(
        "iracing_league_session_auditor.cli.weather_chart.render_forecast_chart",
        return_value=b"png",
    ):
        return build_weather_image(session)


class TestForecastDebugDump(unittest.TestCase):
    """WEATHER_DEBUG_DIR records observations for offline axis analysis."""

    def test_dump_written_with_wall_clock_and_frames(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = _build_with_forecast(
                DEBUG_SESSION, {WEATHER_DEBUG_DIR_ENV: tmp}
            )
            self.assertEqual(result, b"png")
            files = os.listdir(tmp)
            self.assertEqual(len(files), 1)
            self.assertTrue(files[0].startswith("42_"))
            self.assertTrue(files[0].endswith("Z.json"))
            with open(os.path.join(tmp, files[0]), encoding="utf-8") as fh:
                record = json.load(fh)
            self.assertIn("captured_utc", record)
            self.assertEqual(record["weather"]["simulated_time_multiplier"], 2)
            self.assertNotIn("weather_url", record["weather"])
            self.assertEqual(
                record["weather_url_path"], "https://example.test/forecast.json"
            )
            self.assertEqual(record["frames"][0]["min"], 0.0)
            self.assertTrue(record["frames"][0]["sun_up"])
            # multiplier 2 session: bands omitted, and the dump shows it.
            self.assertEqual(record["schedule"], [])

    def test_no_dump_when_env_unset(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            result = _build_with_forecast(DEBUG_SESSION, {})
            self.assertEqual(result, b"png")
            self.assertEqual(os.listdir(tmp), [])

    def test_dump_written_even_when_forecast_unusable(self) -> None:
        # Unknown document shapes must be captured for offline learning:
        # the dump lands before the points check.
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(
                "os.environ", {WEATHER_DEBUG_DIR_ENV: tmp}, clear=True
            ), patch(
                "iracing_league_session_auditor.cli.weather_forecast.fetch_forecast",
                return_value={
                    "points": [],
                    "errors": ["forecast document contains no forecast blocks"],
                    "raw_head": '{"timeline": [{"t_min": 0}]}',
                },
            ), patch(
                "iracing_league_session_auditor.cli.weather_chart.render_forecast_chart",
            ) as render:
                result = build_weather_image(DEBUG_SESSION)
            self.assertIsNone(result)
            render.assert_not_called()
            files = os.listdir(tmp)
            self.assertEqual(len(files), 1)
            with open(os.path.join(tmp, files[0]), encoding="utf-8") as fh:
                record = json.load(fh)
            self.assertEqual(
                record["forecast_errors"],
                ["forecast document contains no forecast blocks"],
            )
            self.assertIn("timeline", record["raw_head"])

    def test_dump_failure_never_breaks_the_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            with patch(
                "iracing_league_session_auditor.cli.os.makedirs",
                side_effect=OSError("denied"),
            ):
                result = _build_with_forecast(
                    DEBUG_SESSION, {WEATHER_DEBUG_DIR_ENV: tmp}
                )
            self.assertEqual(result, b"png")


if __name__ == "__main__":
    unittest.main()
