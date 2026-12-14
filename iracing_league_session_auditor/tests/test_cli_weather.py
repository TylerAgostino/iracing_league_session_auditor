"""Tests for the inline weather forecast image gating and rendering."""

import unittest
from unittest.mock import patch

from ..cli import build_weather_image, weather_image_enabled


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


class TestUnusableForecastLogging(unittest.TestCase):
    def test_body_head_logged_for_unknown_shape(self) -> None:
        # The log line is the capture mechanism for unrecognized document
        # shapes (e.g. per-session weather timelines); patch the logger
        # method so other modules' logging.disable cannot swallow it.
        from .. import cli

        with patch(
            "iracing_league_session_auditor.cli.weather_forecast.fetch_forecast",
            return_value={
                "points": [],
                "errors": ["forecast document contains no forecast blocks"],
                "raw_head": '{"timeline": [{"t_min": 0}]}',
            },
        ), patch.object(cli.logger, "warning") as warn:
            self.assertIsNone(build_weather_image(SESSION))
        messages = [call.args[0] for call in warn.call_args_list]
        self.assertTrue(
            any("Forecast body head" in m for m in messages),
            msg=str(messages),
        )
        self.assertTrue(
            any("timeline" in m for m in messages),
            msg=str(messages),
        )


if __name__ == "__main__":
    unittest.main()
