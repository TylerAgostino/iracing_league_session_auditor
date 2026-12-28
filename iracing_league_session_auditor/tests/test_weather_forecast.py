# pyright: basic
"""
Tests for the weather_forecast module: scaled-unit decoding, defensive
parsing, and fetch error handling.
"""

import json
import os
import unittest
from unittest.mock import MagicMock, patch

from iracing_league_session_auditor.modules import weather_forecast

FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "weather_forecast.json"
)


def load_fixture() -> list:
    with open(FIXTURE_PATH, encoding="utf-8") as handle:
        return json.load(handle)


class TestParseForecast(unittest.TestCase):
    def test_real_document_decodes_scaled_units(self):
        result = weather_forecast.parse_forecast(load_fixture())
        self.assertEqual(result["errors"], [])
        points = result["points"]
        self.assertEqual(len(points), 7)

        first = points[0]
        self.assertEqual(first["minutes_from_start"], -125)
        self.assertEqual(first["timestamp"], "2024-04-13T13:00:00")
        self.assertAlmostEqual(first["temp_c"], 18.67)  # 1867 / 100
        self.assertAlmostEqual(first["humidity_pct"], 100.0)  # 10000 / 100
        self.assertAlmostEqual(first["cloud_pct"], 97.7)  # 977 / 10
        self.assertAlmostEqual(first["precip_mm_per_hr"], 4.7)  # 47 / 10
        self.assertAlmostEqual(first["precip_chance_pct"], 99.99)
        self.assertEqual(first["wind_dir_deg"], 244)
        self.assertIs(first["allow_precip"], True)
        self.assertIs(first["affects_session"], False)

    def test_points_sorted_by_time_offset(self):
        blocks = load_fixture()
        shuffled = [blocks[3], blocks[0], blocks[6], blocks[1]]
        result = weather_forecast.parse_forecast(shuffled)
        offsets = [p["minutes_from_start"] for p in result["points"]]
        self.assertEqual(offsets, sorted(offsets))

    def test_wrapped_document_is_unwrapped(self):
        result = weather_forecast.parse_forecast({"forecasts": load_fixture()})
        self.assertEqual(len(result["points"]), 7)
        self.assertEqual(result["errors"], [])

    def test_missing_fields_decode_to_none(self):
        result = weather_forecast.parse_forecast([{"index": 0, "time_offset": 10}])
        point = result["points"][0]
        self.assertIsNone(point["temp_c"])
        self.assertIsNone(point["timestamp"])
        self.assertIsNone(point["cloud_pct"])

    def test_bad_types_are_skipped_not_raised(self):
        result = weather_forecast.parse_forecast(
            [{"air_temp": "hot", "cloud_cover": True, "precip_amount": None}]
        )
        point = result["points"][0]
        self.assertIsNone(point["temp_c"])
        self.assertIsNone(point["cloud_pct"])
        self.assertIsNone(point["precip_mm_per_hr"])

    def test_empty_and_malformed_documents(self):
        for payload in ([], {}, "not a list", None, {"other": 1}):
            result = weather_forecast.parse_forecast(payload)
            self.assertEqual(result["points"], [])
            self.assertTrue(result["errors"])

    def test_unparseable_timestamp_reported(self):
        result = weather_forecast.parse_forecast(
            [{"index": 0, "time_offset": 0, "timestamp": "yesterday-ish"}]
        )
        self.assertIsNone(result["points"][0]["timestamp"])
        self.assertTrue(any("timestamp" in e for e in result["errors"]))


    def test_event_timeline_documents_are_diagnosed_not_misparsed(self):
        # Live capture from a weather_id=LOCAL session: a keyframes list of
        # event_type/index/time_offset only - a weather event schedule, not
        # a value forecast. It must be named precisely, not called "no
        # forecast blocks", and must never decode to value-less points.
        payload = {
            "keyframes": [
                {"event_type": 1, "index": 0, "time_offset": -120},
                {"event_type": 6, "index": 1, "time_offset": 23},
                {"event_type": 1, "index": 2, "time_offset": 38},
                {"event_type": 7, "index": 3, "time_offset": 56},
                {"event_type": 1, "index": 4, "time_offset": 71},
                {"event_type": 7, "index": 5, "time_offset": 1465},
                {"index": 6, "event_type": 7, "time_offset": 1495},
            ],
            "wind_direction_option": 0,
            "wind_speed_option": 0,
            "temperature_option": 0,
            "weather_id": "LOCAL",
            "version": 3,
        }
        result = weather_forecast.parse_forecast(payload)
        self.assertEqual(result["points"], [])
        self.assertEqual(result["errors"], [])
        events = result["events"]
        self.assertEqual([e["start_min"] for e in events], [-120.0, 23.0, 38.0, 56.0, 71.0, 1465.0, 1495.0])
        # The conditions observed in-game for this session.
        self.assertEqual(
            [e["label"] for e in events],
            [
                "Partly Cloudy",
                "Light Rain",
                "Partly Cloudy",
                "Moderate Rain",
                "Partly Cloudy",
                "Moderate Rain",
                "Moderate Rain",
            ],
        )

    def test_event_timeline_skips_malformed_frames(self):
        payload = {
            "weather_id": "LOCAL",
            "keyframes": [
                {"event_type": 1, "time_offset": 0},
                {"event_type": "7", "time_offset": 10},  # non-int code
                {"event_type": 6},                        # no offset
                {"event_type": 6, "time_offset": None},   # null offset
                [],
            ],
        }
        events = weather_forecast.parse_event_timeline(payload)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["event_type"], 1)

    def test_unknown_event_codes_render_as_raw_code(self):
        self.assertEqual(weather_forecast.event_type_label(7), "Moderate Rain")
        self.assertEqual(weather_forecast.event_type_label(42), "Event 42")
        self.assertNotIn(42, weather_forecast.EVENT_TYPE_LABELS)

    def test_keyframes_with_values_still_parse(self):
        # A frame carrying a real forecast field is a value forecast, even
        # wrapped under "keyframes": detection must not shadow it.
        payload = {
            "keyframes": [{"index": 0, "time_offset": 0, "air_temp": 2000}]
        }
        result = weather_forecast.parse_forecast(payload)
        self.assertEqual(result["errors"], [])
        self.assertEqual(len(result["points"]), 1)
        point = result["points"][0]
        self.assertEqual(point["minutes_from_start"], 0.0)
        self.assertIsNotNone(point["temp_c"])


class TestFetchForecast(unittest.TestCase):
    def test_success_path(self):
        fake_response = MagicMock()
        fake_response.text = json.dumps(load_fixture())
        with patch(
            "iracing_league_session_auditor.modules.weather_forecast.requests.get",
            return_value=fake_response,
        ) as get:
            result = weather_forecast.fetch_forecast("https://example.test/f.json")
        get.assert_called_once()
        self.assertEqual(len(result["points"]), 7)

    def test_http_error_returns_errors(self):
        import requests

        with patch(
            "iracing_league_session_auditor.modules.weather_forecast.requests.get",
            side_effect=requests.RequestException("403 expired"),
        ):
            result = weather_forecast.fetch_forecast("https://example.test/f.json")
        self.assertEqual(result["points"], [])
        self.assertTrue(any("403" in e for e in result["errors"]))

    def test_invalid_json_returns_errors(self):
        fake_response = MagicMock()
        fake_response.text = "<html>AccessDenied</html>"
        with patch(
            "iracing_league_session_auditor.modules.weather_forecast.requests.get",
            return_value=fake_response,
        ):
            result = weather_forecast.fetch_forecast("https://example.test/f.json")
        self.assertEqual(result["points"], [])
        self.assertTrue(any("invalid JSON" in e for e in result["errors"]))

    def test_missing_url(self):
        result = weather_forecast.fetch_forecast("")
        self.assertEqual(result["points"], [])

    def test_unrecognized_shape_carries_raw_head(self):
        # A document that parses to zero points must still reveal its shape
        # for offline learning via the debug dump.
        fake_response = MagicMock()
        fake_response.text = json.dumps({"timeline": [{"t_min": 0}]})
        with patch(
            "iracing_league_session_auditor.modules.weather_forecast.requests.get",
            return_value=fake_response,
        ):
            result = weather_forecast.fetch_forecast("https://example.test/f.json")
        self.assertEqual(result["points"], [])
        self.assertIn("timeline", result["raw_head"])

    def test_valid_parse_carries_no_raw_head(self):
        fake_response = MagicMock()
        fake_response.text = json.dumps(load_fixture())
        with patch(
            "iracing_league_session_auditor.modules.weather_forecast.requests.get",
            return_value=fake_response,
        ):
            result = weather_forecast.fetch_forecast("https://example.test/f.json")
        self.assertNotIn("raw_head", result)


class TestTemperatureUnits(unittest.TestCase):
    def test_convert_to_fahrenheit(self):
        self.assertAlmostEqual(
            weather_forecast.convert_temp(18.67, use_fahrenheit=True), 65.606, places=3
        )
        self.assertEqual(weather_forecast.convert_temp(None, True), None)

    def test_metric_passthrough(self):
        self.assertEqual(weather_forecast.convert_temp(18.67, False), 18.67)

    def test_session_uses_fahrenheit(self):
        self.assertTrue(
            weather_forecast.session_uses_fahrenheit({"weather": {"temp_units": 0}})
        )
        self.assertFalse(
            weather_forecast.session_uses_fahrenheit({"weather": {"temp_units": 1}})
        )
        self.assertFalse(weather_forecast.session_uses_fahrenheit({}))
        self.assertFalse(weather_forecast.session_uses_fahrenheit({"weather": "junk"}))


class TestSessionSchedule(unittest.TestCase):
    def test_segments_in_track_order_contiguous_from_zero(self):
        session = {
            "warmup_length": 5,
            "practice_length": 20,
            "lone_qualify": True,
            "qualify_length": 15,
            "race_length": 30,
        }
        self.assertEqual(
            weather_forecast.session_schedule(session),
            [
                {"label": "Warmup", "start_min": 0, "length_min": 5},
                {"label": "Practice", "start_min": 5, "length_min": 20},
                {"label": "Qualifying", "start_min": 25, "length_min": 15},
                {"label": "Race", "start_min": 40, "length_min": 30},
            ],
        )

    def test_open_qualifying_without_a_race_is_its_own_segment(self):
        for multiplier, offsets, start in (
            (1, [], 30),
            (1, [40], 40),
            (2, [70], 70),
        ):
            with self.subTest(multiplier=multiplier, offsets=offsets):
                session = {
                    "practice_length": 30,
                    "qualify_length": 20,
                    "lone_qualify": False,
                    "race_length": 0,
                    "race_laps": 0,
                    "weather": {
                        "simulated_time_multiplier": multiplier,
                        "simulated_time_offsets": offsets,
                    },
                }
                self.assertEqual(
                    weather_forecast.session_schedule(session),
                    [
                        {"label": "Practice", "start_min": 0, "length_min": 30},
                        {"label": "Qualifying", "start_min": start, "length_min": 20},
                    ],
                )

    def test_qualifying_without_lone_qualify_is_not_a_segment(self):
        # "No Quali Monday Night" regression: the template's qualify_length
        # describes nothing that actually runs outside the practice window.
        session = {
            "practice_length": 20,
            "lone_qualify": False,
            "qualify_length": 20,
            "race_length": 30,
        }
        self.assertEqual(
            weather_forecast.session_schedule(session),
            [
                {"label": "Practice", "start_min": 0, "length_min": 20},
                {"label": "Race", "start_min": 20, "length_min": 30},
            ],
        )

    def test_lap_limited_race_does_not_add_open_qualifying_segment(self):
        session = {
            "practice_length": 20,
            "lone_qualify": False,
            "qualify_length": 20,
            "race_length": 0,
            "race_laps": 30,
        }
        schedule = weather_forecast.session_schedule(session)
        self.assertNotIn("Qualifying", [segment["label"] for segment in schedule])

    def test_heat_phases_come_from_heat_ses_info_not_template_fields(self):
        # Real "No Quali Monday Night" shape: top-level qualify/race lengths
        # are template noise; heat_ses_info drives the run order.
        session = {
            "practice_length": 20,
            "qualify_length": 20,
            "race_length": 20,
            "is_heat_racing": True,
            "heat_ses_info": {
                "pre_qual_practice_length_minutes": 75,
                "qual_length_minutes": 0,
                "pre_main_practice_length_minutes": 0,
                "heat_length_minutes": 15,
                "consolation_run_always": True,
                "consolation_num_to_consolation": 0,
                "consolation_first_session_length_minutes": 15,
                "main_length_minutes": 15,
            },
        }
        self.assertEqual(
            weather_forecast.session_schedule(session),
            [
                {"label": "Practice", "start_min": 0, "length_min": 75},
                {"label": "Heats", "start_min": 75, "length_min": 15},
                {"label": "Consolation", "start_min": 90, "length_min": 15},
                {"label": "Feature", "start_min": 105, "length_min": 15},
            ],
        )

    def test_heat_phases_run_practice_qualifying_heats_warmup_feature(self):
        session = {
            "is_heat_racing": True,
            "heat_ses_info": {
                "pre_qual_practice_length_minutes": 10,
                "qual_length_minutes": 5,
                "pre_main_practice_length_minutes": 10,
                "heat_length_minutes": 15,
                "main_length_minutes": 20,
            },
        }
        self.assertEqual(
            weather_forecast.session_schedule(session),
            [
                {"label": "Practice", "start_min": 0, "length_min": 10},
                {"label": "Qualifying", "start_min": 10, "length_min": 5},
                {"label": "Heats", "start_min": 15, "length_min": 15},
                {"label": "Warmup", "start_min": 30, "length_min": 10},
                {"label": "Feature", "start_min": 40, "length_min": 20},
            ],
        )

    def test_zero_and_missing_lengths_are_skipped(self):
        session = {"warmup_length": 0, "practice_length": None, "race_length": 25}
        self.assertEqual(
            weather_forecast.session_schedule(session),
            [{"label": "Race", "start_min": 0, "length_min": 25}],
        )

    def test_no_timing_fields_yields_no_segments(self):
        self.assertEqual(weather_forecast.session_schedule({}), [])

    def test_heat_racing_without_heat_info_falls_back_to_template(self):
        # No phase detail to work with: the generic top-level fields are the
        # only signal left.
        session = {"is_heat_racing": True, "heat_ses_info": None, "race_length": 20}
        self.assertEqual(
            weather_forecast.session_schedule(session),
            [{"label": "Race", "start_min": 0, "length_min": 20}],
        )

    def _heat_session(self):
        # Real "No Quali Monday Night" payload shape.
        return {
            "is_heat_racing": True,
            "heat_ses_info": {
                "pre_qual_practice_length_minutes": 75,
                "qual_length_minutes": 0,
                "pre_main_practice_length_minutes": 0,
                "heat_length_minutes": 15,
                "consolation_run_always": True,
                "consolation_first_session_length_minutes": 15,
                "main_length_minutes": 15,
            },
        }

    def test_simulated_time_offsets_reanchor_starts_with_gaps(self):
        # Real weather block (multiplier 1): subsessions after the first
        # start at 85, 115 and 175 schedule minutes, leaving lobby gaps
        # between the config phases.
        session = self._heat_session()
        session["weather"] = {
            "simulated_time_multiplier": 1,
            "simulated_time_offsets": [85, 115, 175],
        }
        self.assertEqual(
            weather_forecast.session_schedule(session),
            [
                {"label": "Practice", "start_min": 0.0, "length_min": 75},
                {"label": "Heats", "start_min": 85.0, "length_min": 15},
                {"label": "Consolation", "start_min": 115.0, "length_min": 15},
                {"label": "Feature", "start_min": 175.0, "length_min": 15},
            ],
        )

    def test_heat_run_order_places_warmup_after_heats(self):
        # Ground truth from a 24h heat payload: with simulated start
        # offsets 850/980/1235/1250 from a 11:30 session clock, the
        # subsessions run Qualifying 01:40, Heats 03:50, Warmup 08:05,
        # Feature 08:20 - the pre-main practice slot is the warmup.
        session = {
            "is_heat_racing": True,
            "heat_ses_info": {
                "pre_qual_practice_length_minutes": 840,
                "qual_length_minutes": 120,
                "heat_length_minutes": 240,
                "pre_main_practice_length_minutes": 5,
                "main_length_minutes": 240,
            },
            "weather": {
                "simulated_time_multiplier": 1,
                "simulated_time_offsets": [850, 980, 1235, 1250],
            },
        }
        self.assertEqual(
            weather_forecast.session_schedule(session),
            [
                {"label": "Practice", "start_min": 0.0, "length_min": 840},
                {"label": "Qualifying", "start_min": 850.0, "length_min": 120},
                {"label": "Heats", "start_min": 980.0, "length_min": 240},
                {"label": "Warmup", "start_min": 1235.0, "length_min": 5},
                {"label": "Feature", "start_min": 1250.0, "length_min": 240},
            ],
        )

    def test_time_acceleration_includes_consolation_from_offsets(self):
        # Ground truth from a 10-day 8x payload: consolation_run_always is
        # false and num_to_consolation is 0, yet five subsession offsets mean
        # six blocks actually run - the consolation slot is present, and every
        # subsession is placed at its real accelerated clock start.
        session = {
            "is_heat_racing": True,
            "heat_ses_info": {
                "pre_qual_practice_length_minutes": 240,
                "qual_length_minutes": 240,
                "heat_length_minutes": 240,
                "consolation_first_session_length_minutes": 240,
                "consolation_run_always": False,
                "consolation_num_to_consolation": 0,
                "pre_main_practice_length_minutes": 240,
                "main_length_minutes": 240,
            },
            "weather": {
                "simulated_time_multiplier": 8,
                "simulated_time_offsets": [2000, 4000, 6040, 11920, 13920],
            },
        }
        with patch.object(weather_forecast.log, "warning") as warn:
            schedule = weather_forecast.session_schedule(session)
        self.assertFalse(warn.called)
        self.assertEqual(
            [segment["label"] for segment in schedule],
            ["Practice", "Qualifying", "Heats", "Consolation", "Warmup", "Feature"],
        )
        self.assertEqual(
            [segment["start_min"] for segment in schedule],
            [0.0, 2000.0, 4000.0, 6040.0, 11920.0, 13920.0],
        )

    def test_offsets_clip_a_phase_that_overshoots_the_next_start(self):
        # heat_length_minutes is a per-run length; when the next
        # subsession starts earlier on the clock, the offsets bound the
        # block instead of letting bands overlap.
        session = {
            "is_heat_racing": True,
            "heat_ses_info": {
                "pre_qual_practice_length_minutes": 0,
                "qual_length_minutes": 0,
                "heat_length_minutes": 240,
                "pre_main_practice_length_minutes": 0,
                "main_length_minutes": 60,
            },
            "weather": {
                "simulated_time_multiplier": 1,
                "simulated_time_offsets": [15],
            },
        }
        self.assertEqual(
            weather_forecast.session_schedule(session),
            [
                {"label": "Heats", "start_min": 0.0, "length_min": 15},
                {"label": "Feature", "start_min": 15.0, "length_min": 60},
            ],
        )

    def test_simulated_time_offsets_count_mismatch_keeps_contiguous(self):
        # Offsets that do not pair one-to-one with the derived segments
        # cannot be trusted to label the same run order: keep config order.
        session = self._heat_session()
        session["weather"] = {"simulated_time_offsets": [85, 115]}
        schedule = weather_forecast.session_schedule(session)
        self.assertEqual(
            [segment["start_min"] for segment in schedule], [0, 75, 90, 105]
        )

    def test_simulated_time_offsets_must_increase(self):
        session = self._heat_session()
        session["weather"] = {"simulated_time_offsets": [115, 85, 175]}
        schedule = weather_forecast.session_schedule(session)
        self.assertEqual(
            [segment["start_min"] for segment in schedule], [0, 75, 90, 105]
        )

    def test_simulated_time_offsets_must_be_numeric(self):
        session = self._heat_session()
        session["weather"] = {"simulated_time_offsets": [85, True, 175]}
        schedule = weather_forecast.session_schedule(session)
        self.assertEqual(
            [segment["start_min"] for segment in schedule], [0, 75, 90, 105]
        )

    def test_single_segment_session_needs_no_offsets(self):
        session = {"race_length": 30, "weather": {"simulated_time_offsets": []}}
        self.assertEqual(
            weather_forecast.session_schedule(session),
            [{"label": "Race", "start_min": 0.0, "length_min": 30}],
        )

    def test_time_acceleration_uses_payload_offsets(self):
        # The weather timeline runs on the session clock and the offsets
        # live on the weather block, so under time acceleration the
        # payload's own placements are used verbatim.
        session = self._heat_session()
        session["weather"] = {
            "simulated_time_multiplier": 2,
            "simulated_time_offsets": [85, 115, 175],
        }
        # Patches the logger method rather than assertLogs: other test
        # modules disable logging process-wide, which would swallow it.
        with patch.object(weather_forecast.log, "warning") as warn:
            schedule = weather_forecast.session_schedule(session)
        self.assertEqual(
            [segment["start_min"] for segment in schedule], [0, 85, 115, 175]
        )
        self.assertFalse(warn.called)

    def test_time_acceleration_malformed_offsets_omit_bands_with_warning(self):
        # Accelerated with offsets that do not describe the run order: no
        # placement is invented, bands are dropped and the reason logged.
        for offsets in ([115, 85, 175], [85, 115], [85, True, 175], None):
            with self.subTest(offsets=offsets):
                session = self._heat_session()
                session["weather"] = {
                    "simulated_time_multiplier": 2,
                    "simulated_time_offsets": offsets,
                }
                with patch.object(weather_forecast.log, "warning") as warn:
                    self.assertEqual(weather_forecast.session_schedule(session), [])
                self.assertTrue(warn.called)
                self.assertIn("simulated_time_multiplier", warn.call_args.args[0])

    def test_offsets_ignored_without_explicit_real_time_multiplier(self):
        # With no multiplier at all, fall back to the config-contiguous
        # baseline rather than trusting unverified offsets; consumption is
        # only stated for payloads that declare an acceleration rate.
        session = self._heat_session()
        session["weather"] = {"simulated_time_offsets": [85, 115, 175]}
        schedule = weather_forecast.session_schedule(session)
        self.assertEqual(
            [segment["start_min"] for segment in schedule], [0, 75, 90, 105]
        )


class TestSessionStartClockHour(unittest.TestCase):
    def test_simulated_start_time_anchors_offset_zero(self):
        # Live payload pair: time_of_day (sky lighting) disagrees with the
        # start time; the start time is the timeline's offset-0 clock.
        session = {
            "weather": {
                "time_of_day": 4,
                "simulated_start_time": "2026-05-15T11:30:00",
            }
        }
        self.assertEqual(
            weather_forecast.session_start_clock_hour(session), 11.5
        )

    def test_sub_minute_start_times(self):
        session = {"weather": {"simulated_start_time": "2026-05-15T12:30:05"}}
        self.assertAlmostEqual(
            weather_forecast.session_start_clock_hour(session), 12.5 + 5 / 3600
        )

    def test_time_of_day_alone_is_not_a_clock(self):
        self.assertIsNone(
            weather_forecast.session_start_clock_hour({"weather": {"time_of_day": 4}})
        )

    def test_missing_or_unusable_returns_none(self):
        self.assertIsNone(weather_forecast.session_start_clock_hour({}))
        self.assertIsNone(weather_forecast.session_start_clock_hour({"weather": {}}))
        self.assertIsNone(
            weather_forecast.session_start_clock_hour(
                {"weather": {"simulated_start_time": "not-a-date"}}
            )
        )
        self.assertIsNone(
            weather_forecast.session_start_clock_hour(
                {"weather": {"simulated_start_time": 1778842800}}
            )
        )


class TestSessionClockMultiplier(unittest.TestCase):
    def test_declared_multiplier(self):
        session = {"weather": {"simulated_time_multiplier": 2}}
        self.assertEqual(weather_forecast.session_clock_multiplier(session), 2.0)

    def test_fractional_multiplier_accepted(self):
        session = {"weather": {"simulated_time_multiplier": 2.5}}
        self.assertEqual(weather_forecast.session_clock_multiplier(session), 2.5)

    def test_absent_or_unusable_is_one(self):
        for weather in (
            {},
            {"simulated_time_multiplier": None},
            {"simulated_time_multiplier": True},
            {"simulated_time_multiplier": 0},
            {"simulated_time_multiplier": -2},
            {"simulated_time_multiplier": "2"},
        ):
            with self.subTest(weather=weather):
                self.assertEqual(
                    weather_forecast.session_clock_multiplier({"weather": weather}), 1.0
                )
        self.assertEqual(weather_forecast.session_clock_multiplier({}), 1.0)


if __name__ == "__main__":
    unittest.main()
