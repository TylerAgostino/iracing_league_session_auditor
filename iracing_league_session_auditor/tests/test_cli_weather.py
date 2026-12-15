"""Tests for the inline weather forecast image gating and rendering."""

import unittest
from unittest.mock import patch

from ..cli import _timeline_header, build_weather_image, weather_image_enabled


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



TIMELINE_EVENTS = [
    {"event_type": 1, "start_min": -120.0, "label": "Partly Cloudy"},
    {"event_type": 6, "start_min": 23.0, "label": "Light Rain"},
    {"event_type": 1, "start_min": 38.0, "label": "Partly Cloudy"},
    {"event_type": 7, "start_min": 56.0, "label": "Moderate Rain"},
]

TIMELINE_SESSION = {
    "session_desc": "Endurance",
    "race_length": 180,
    "weather": {
        "weather_url": "https://example.test/timeline.json",
        "temp_units": 0,
        "temp_value": 78,
        "rel_humidity": 45,
        "simulated_start_time": "2026-05-15T12:00:00",
        "simulated_time_multiplier": 2,
        # Single-segment config: no later subsession starts to place.
        "simulated_time_offsets": [],
    },
}


class TestBuildTimelineImage(unittest.TestCase):
    """Event-timeline forecasts render the condition-strip chart instead."""

    def test_events_render_timeline_with_constants_header(self) -> None:
        with patch(
            "iracing_league_session_auditor.cli.weather_forecast.fetch_forecast",
            return_value={"points": [], "events": TIMELINE_EVENTS, "errors": []},
        ), patch(
            "iracing_league_session_auditor.cli.weather_chart"
            ".render_weather_timeline_chart",
            return_value=b"png",
        ) as render:
            result = build_weather_image(TIMELINE_SESSION)
        self.assertEqual(result, b"png")
        args, kwargs = render.call_args
        self.assertEqual(args[0], TIMELINE_EVENTS)
        self.assertIn("Weather timeline", kwargs["title"])
        self.assertEqual(
            kwargs["header"],
            "Temp 78\u00b0F / 25.6\u00b0C    \u2022    Humidity 45%"
            "    \u2022    2x time acceleration",
        )
        # Subsession bands are passed through for the shared time axis.
        self.assertTrue(kwargs["schedule"])
        # simulated_start_time anchors the clock axis; the multiplier
        # scales how fast the simulation clock runs per timeline minute.
        self.assertEqual(kwargs["start_clock_hour"], 12.0)
        self.assertEqual(kwargs["clock_multiplier"], 2.0)

    def test_timeline_header_metric_conversion(self) -> None:
        session = {
            "weather": {"temp_units": 1, "temp_value": 25.0, "rel_humidity": 60}
        }
        self.assertEqual(
            _timeline_header(session), "Temp 77\u00b0F / 25.0\u00b0C    \u2022    Humidity 60%"
        )

    def test_timeline_header_omits_missing_fields(self) -> None:
        self.assertEqual(_timeline_header({"weather": {}}), "")
        self.assertEqual(_timeline_header({}), "")

    def test_timeline_header_states_fractional_acceleration(self) -> None:
        session = {
            "weather": {
                "rel_humidity": 60,
                "simulated_time_multiplier": 2.5,
            }
        }
        self.assertEqual(
            _timeline_header(session),
            "Humidity 60%    \u2022    2.5x time acceleration",
        )

    def test_timeline_render_failure_returns_none(self) -> None:
        with patch(
            "iracing_league_session_auditor.cli.weather_forecast.fetch_forecast",
            return_value={"points": [], "events": TIMELINE_EVENTS, "errors": []},
        ), patch(
            "iracing_league_session_auditor.cli.weather_chart"
            ".render_weather_timeline_chart",
            side_effect=RuntimeError("boom"),
        ):
            self.assertIsNone(build_weather_image(TIMELINE_SESSION))


if __name__ == "__main__":
    unittest.main()
