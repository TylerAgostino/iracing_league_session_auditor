# pyright: basic
"""
Tests for the Notifier class.

This test module verifies the functionality of the Notifier class
which is responsible for sending notifications via webhooks.

The tests include both unit tests with mocked responses and
integration tests that make real HTTP requests.

Integration Test Usage:
----------------------
To run the integration tests with a real webhook:

1. Set the TEST_WEBHOOK_URL environment variable to a valid webhook URL:

   # Linux/Mac
   export TEST_WEBHOOK_URL="https://discord.com/api/webhooks/your_webhook_url"

   # Windows
   set TEST_WEBHOOK_URL=https://discord.com/api/webhooks/your_webhook_url

2. Run the tests:

   pytest iracing_league_session_auditor/tests/test_notifier.py -v

   or

   python -m unittest iracing_league_session_auditor/tests/test_notifier.py

If the TEST_WEBHOOK_URL environment variable is not set, the integration
tests will be skipped automatically.

The integration tests include:
1. A simple test with a basic webhook message
2. A comprehensive test with realistic validation result payloads that
   simulate both successful and failed validations
"""

import unittest
import os
from unittest.mock import patch, MagicMock
import json
import logging
import requests
from ..modules.notifier import (
    EMBED_DESCRIPTION_LIMIT,
    EMBEDS_PER_MESSAGE,
    EMBED_TOTAL_CHAR_LIMIT,
    Notifier,
    chunk_text,
    embed_cost,
)

# Set up logging to avoid actual log outputs during tests
logging.disable(logging.CRITICAL)

# Environment variable name for real webhook URL for integration tests
WEBHOOK_URL_ENV = "TEST_WEBHOOK_URL"


class TestNotifier(unittest.TestCase):
    """Test the Notifier class functionality."""

    def setUp(self) -> None:
        """Set up test environment."""
        self.webhook_url = "https://discord.com/api/webhooks/test_webhook"
        self.notifier = Notifier(self.webhook_url)

        # Sample payload to be sent in notifications
        self.sample_payload = {
            "session_id": 12345,
            "validation_results": [
                {
                    "field": "track_name",
                    "status": "mismatch",
                    "expected": "Spa",
                    "actual": "Monza",
                },
                {"field": "car_count", "status": "match", "expected": 20, "actual": 20},
            ],
            "validation_passed": False,
        }

        # String version of the payload for direct comparison
        self.sample_payload_str = json.dumps(self.sample_payload)

    def test_init(self) -> None:
        """Test that Notifier initializes with the correct webhook URL."""
        self.assertEqual(
            self.webhook_url,
            self.notifier.webhook_url,
            "Webhook URL should be stored correctly",
        )

    @patch("requests.post")
    def test_send_notification_success(self, mock_post) -> None:
        """Test successful notification sending."""
        # Set up the mock to return a 204 status code for successful Discord webhook
        mock_response = MagicMock()
        mock_response.status_code = 204
        mock_post.return_value = mock_response

        # Send a notification with our sample payload
        response = self.notifier.send_notification(self.sample_payload)

        # Verify that requests.post was called with the correct arguments
        mock_post.assert_called_once_with(
            self.webhook_url,
            json=self.sample_payload,
            headers={"Content-Type": "application/json"},
        )

        # Check that the response is correctly returned
        self.assertEqual(
            response,
            mock_response,
            "send_notification should return the response from requests.post",
        )

    @patch("requests.post")
    def test_send_notification_failure(self, mock_post) -> None:
        """Test handling of failed notification sending."""
        # Set up the mock to return an error status code
        mock_response = MagicMock()
        mock_response.status_code = 400
        mock_response.text = "Bad Request"
        mock_post.return_value = mock_response

        # Send a notification with our sample payload
        response = self.notifier.send_notification(self.sample_payload)

        # Verify that requests.post was called with the correct arguments
        mock_post.assert_called_once_with(
            self.webhook_url,
            json=self.sample_payload,
            headers={"Content-Type": "application/json"},
        )

        # Check that the response is correctly returned even on failure
        self.assertEqual(
            response,
            mock_response,
            "send_notification should return the response from requests.post even on failure",
        )

    @patch("requests.post")
    def test_send_notification_network_error(self, mock_post) -> None:
        """Test handling of network errors during notification sending."""
        # Set up the mock to raise a network error
        mock_post.side_effect = requests.exceptions.RequestException("Network error")

        # The method should handle the exception gracefully
        with self.assertRaises(requests.exceptions.RequestException):
            self.notifier.send_notification(self.sample_payload)

        # Verify that requests.post was called with the correct arguments
        mock_post.assert_called_once_with(
            self.webhook_url,
            json=self.sample_payload,
            headers={"Content-Type": "application/json"},
        )

    @patch("logging.Logger.info")
    @patch("requests.post")
    def test_logging_on_success(self, mock_post, mock_log_info) -> None:
        """Test that successful notifications are logged."""
        # Set up the mock to return a successful response
        mock_response = MagicMock()
        mock_response.status_code = 204
        mock_post.return_value = mock_response

        # Send a notification
        self.notifier.send_notification(self.sample_payload)

        # Verify that logging.info was called for both the sending attempt and success
        self.assertEqual(mock_log_info.call_count, 2)
        # First call should be about sending
        mock_log_info.assert_any_call(
            f"Sending notification to {self.webhook_url}: {self.sample_payload}"
        )
        # Second call should be about success
        mock_log_info.assert_any_call("Results sent to Discord successfully.")

    @patch("logging.Logger.error")
    @patch("requests.post")
    def test_logging_on_failure(self, mock_post, mock_log_error) -> None:
        """Test that failed notifications are logged as errors."""
        # Set up the mock to return an error response
        mock_response = MagicMock()
        mock_response.status_code = 400
        mock_response.text = "Bad Request"
        mock_post.return_value = mock_response

        # Send a notification
        self.notifier.send_notification(self.sample_payload)

        # Verify that logging.error was called for the failure
        mock_log_error.assert_called_once_with(
            f"Failed to send results to Discord: {mock_response.status_code} - {mock_response.text}"
        )

    def test_integration_real_webhook(self) -> None:
        """
        Integration test that makes an actual webhook call.

        This test only runs if the TEST_WEBHOOK_URL environment variable is set.
        It sends a real HTTP request to the specified webhook URL and verifies the response.

        To run this test:
        1. Set the TEST_WEBHOOK_URL environment variable to a valid Discord webhook URL
        2. Run the tests normally
        """
        # Skip this test if no real webhook URL is provided in environment variables
        webhook_url = os.environ.get(WEBHOOK_URL_ENV)
        if not webhook_url:
            self.skipTest(
                f"Skipping integration test: {WEBHOOK_URL_ENV} environment variable not set"
            )

        # Create a test payload that won't cause problems with the real webhook
        test_payload = {
            "content": "This is a test notification from the iRacing League Session Auditor test suite",
            "test_data": {
                "session_id": 99999,
                "validation_results": [
                    {
                        "field": "test_field",
                        "status": "match",
                        "expected": "test",
                        "actual": "test",
                    }
                ],
                "validation_passed": True,
            },
        }

        # Create a new notifier with the real webhook URL
        real_notifier = Notifier(webhook_url)

        # Send an actual notification
        response = real_notifier.send_notification(test_payload)

        # Verify that the request was successful (Discord returns 204 No Content on success)
        self.assertEqual(
            response.status_code,
            204,
            f"Expected 204 status code, got {response.status_code} with content: {response.text}",
        )

    def test_integration_with_validation_results(self) -> None:
        """
        Integration test that sends a realistic validation result payload to a real webhook.

        This test simulates the exact format of validation results that would be sent
        by the validator in the actual application flow.

        This test only runs if the TEST_WEBHOOK_URL environment variable is set.
        """
        # Skip this test if no real webhook URL is provided in environment variables
        webhook_url = os.environ.get(WEBHOOK_URL_ENV)
        if not webhook_url:
            self.skipTest(
                f"Skipping integration test: {WEBHOOK_URL_ENV} environment variable not set"
            )

        # Create a realistic validation results payload similar to what would be
        # produced by SessionValidator.format_validation_results()
        PASS_ICON = "✅"
        FAIL_ICON = "❌"

        # Scenario 1: Failed validation
        failed_validation_payload = "\n".join(
            [
                f"{FAIL_ICON} No exact match found for any expectation.",
                "Expectation: Weekly Series Race",
                "Invalid fields:",
                f"  {FAIL_ICON} Field 'track_name' expected 'Spa', got 'Monza'",
                f"  {FAIL_ICON} Field 'car_count' expected 20, got 18",
                f"  {FAIL_ICON} Field 'session_name' expected 'Weekly GT3 Series', got 'GT3 Special Event'",
            ]
        )

        # Scenario 2: Passed validation
        passed_validation_payload = "\n".join(
            [
                f"{PASS_ICON} Exact match found for expectation.",
                "Expectation details: "
                + json.dumps(
                    {
                        "name": "Weekly Series Race",
                        "track_name": "Spa",
                        "car_count": 20,
                        "session_name": "Weekly GT3 Series",
                    },
                    indent=2,
                ),
            ]
        )

        # Create Discord-friendly payloads with the validation results
        failed_payload = {
            "content": "**VALIDATION FAILED**",
            "embeds": [
                {
                    "title": "Session Validation Results",
                    "description": failed_validation_payload,
                    "color": 16711680,  # Red color for failure
                }
            ],
        }

        passed_payload = {
            "content": "**VALIDATION PASSED**",
            "embeds": [
                {
                    "title": "Session Validation Results",
                    "description": passed_validation_payload,
                    "color": 65280,  # Green color for success
                }
            ],
        }

        # Create a new notifier with the real webhook URL
        real_notifier = Notifier(webhook_url)

        # Send both notifications and verify responses
        for payload, scenario in [
            (failed_payload, "Failed validation"),
            (passed_payload, "Passed validation"),
        ]:
            # Add test identifier to avoid confusion with real alerts
            payload["content"] = f"[TEST] {payload['content']}"

            # Send the notification
            response = real_notifier.send_notification(payload)

            # Verify that the request was successful
            self.assertEqual(
                response.status_code,
                204,
                f"Expected 204 status code for {scenario}, got {response.status_code} with content: {response.text}",
            )


    def test_integration_oversized_validation_results(self) -> None:
        """
        Integration test for validation output longer than Discord's embed limit.

        Sends a deliberately oversized report and asserts that every split-out
        message is accepted. Only runs if TEST_WEBHOOK_URL is set, and posts
        several visible messages to that channel when it does.
        """
        webhook_url = os.environ.get(WEBHOOK_URL_ENV)
        if not webhook_url:
            self.skipTest(
                f"Skipping integration test: {WEBHOOK_URL_ENV} environment variable not set"
            )

        FAIL_ICON = "❌"
        oversized = "\n".join(
            [f"{FAIL_ICON} No exact match found for any expectation."]
            + [
                f"  {FAIL_ICON} Field 'field_{i}' expected 'expected_value', got 'actual_value'"
                for i in range(200)
            ]
        )
        payload = {
            "content": "[TEST] oversized report split check",
            "embeds": [
                {
                    "title": "Session Validation Results",
                    "description": oversized,
                    "color": 16711680,
                }
            ],
        }

        real_notifier = Notifier(webhook_url)
        responses = []
        real_post = requests.post

        def record(*args, **kwargs):
            response = real_post(*args, **kwargs)
            responses.append(response)
            return response

        with patch("requests.post", side_effect=record):
            real_notifier.send_notification(payload)

        self.assertGreater(
            len(responses),
            1,
            f"Expected a {len(oversized)}-character report to split across messages",
        )
        for index, response in enumerate(responses, start=1):
            self.assertEqual(
                response.status_code,
                204,
                f"Expected 204 for split message {index}, got {response.status_code} with content: {response.text}",
            )


class TestNotifierFileUpload(unittest.TestCase):
    """The forecast image must ride inside the audit post as one multipart execute."""

    def setUp(self) -> None:
        self.webhook_url = "https://discord.com/api/webhooks/1/token"
        self.notifier = Notifier(self.webhook_url)
        self.image_payload = {
            "content": "audit",
            "embeds": [
                {"description": "report"},
                {"image": {"url": "attachments://weather_forecast.png"}},
            ],
        }
        self.files = {"weather_forecast.png": b"png-bytes"}

    @patch("requests.post")
    def test_image_and_audit_post_as_one_multipart_message(self, mock_post) -> None:
        mock_post.return_value = MagicMock(status_code=204)

        self.notifier.send_notification(self.image_payload, files=self.files)

        mock_post.assert_called_once()
        args, kwargs = mock_post.call_args
        self.assertEqual(args[0], self.webhook_url)
        self.assertNotIn("json", kwargs)
        sent = json.loads(kwargs["data"]["payload_json"])
        self.assertEqual(sent, self.image_payload)
        (field, (filename, data, mime)), = kwargs["files"].items()
        self.assertEqual(field, "files[weather_forecast.png]")
        self.assertEqual(filename, "weather_forecast.png")
        self.assertEqual(data, b"png-bytes")
        self.assertEqual(mime, "image/png")

    @patch("requests.post")
    def test_split_audit_attaches_image_to_final_request_only(self, mock_post) -> None:
        mock_post.return_value = MagicMock(status_code=204)
        line = "x" * 59 + "\n"
        payload = {
            "content": "audit",
            "embeds": [
                {"description": line * (9000 // len(line))},
                {"image": {"url": "attachments://weather_forecast.png"}},
            ],
        }

        self.notifier.send_notification(payload, files=self.files)

        self.assertGreater(mock_post.call_count, 1)
        calls = mock_post.call_args_list
        for call in calls[:-1]:
            self.assertNotIn("files", call.kwargs)
        final = calls[-1]
        (field, (_, data, _)), = final.kwargs["files"].items()
        self.assertEqual(field, "files[weather_forecast.png]")
        self.assertEqual(data, b"png-bytes")
        sent = json.loads(final.kwargs["data"]["payload_json"])
        self.assertIn(
            "attachments://weather_forecast.png",
            json.dumps(sent),
            "the attachments:// embed must share the request carrying the file",
        )

    @patch("requests.post")
    def test_send_notification_without_files_stays_json(self, mock_post) -> None:
        """Audit posts without an image are unaffected: plain JSON."""
        mock_post.return_value = MagicMock(status_code=204)

        self.notifier.send_notification({"content": "report"})

        _, kwargs = mock_post.call_args
        self.assertNotIn("files", kwargs)
        self.assertEqual(kwargs["json"], {"content": "report"})


class TestNotifierEmbedSplitting(unittest.TestCase):
    """Test that oversized embeds are split instead of rejected by Discord."""

    def setUp(self) -> None:
        self.webhook_url = "https://discord.com/api/webhooks/test_webhook"
        self.notifier = Notifier(self.webhook_url)

    @staticmethod
    def _lines(count: int, width: int = 60) -> str:
        """Multi-line text of exactly ``count`` characters."""
        line = "x" * (width - 1) + "\n"
        return line * (count // width) + "y" * (count % width)

    def test_chunk_text_preserves_content_and_limits(self) -> None:
        text = self._lines(20000)
        chunks = chunk_text(text, EMBED_DESCRIPTION_LIMIT)
        self.assertTrue(all(len(chunk) <= EMBED_DESCRIPTION_LIMIT for chunk in chunks))
        self.assertEqual("".join(chunks), text)

    def test_chunk_text_hard_splits_single_long_line(self) -> None:
        text = "y" * 9000
        chunks = chunk_text(text, EMBED_DESCRIPTION_LIMIT)
        self.assertEqual("".join(chunks), text)
        self.assertTrue(all(len(chunk) <= EMBED_DESCRIPTION_LIMIT for chunk in chunks))

    @patch("requests.post")
    def test_short_embed_posts_unchanged_single_message(self, mock_post) -> None:
        mock_response = MagicMock()
        mock_response.status_code = 204
        mock_post.return_value = mock_response
        payload = {
            "content": "**VALIDATION PASSED**",
            "embeds": [{"title": "T", "description": "short", "color": 65280}],
        }

        self.notifier.send_notification(payload)

        mock_post.assert_called_once_with(
            self.webhook_url,
            json=payload,
            headers={"Content-Type": "application/json"},
        )

    @patch("requests.post")
    def test_oversized_description_splits_into_multiple_posts(self, mock_post) -> None:
        mock_response = MagicMock()
        mock_response.status_code = 204
        mock_post.return_value = mock_response
        description = self._lines(20000)
        payload = {
            "content": "**VALIDATION FAILED**",
            "embeds": [{"title": "Results", "description": description, "color": 1}],
        }

        self.notifier.send_notification(payload)

        self.assertGreater(mock_post.call_count, 1)
        sent = [call.kwargs["json"] for call in mock_post.call_args_list]
        posted = [body["embeds"] for body in sent]
        self.assertEqual(
            "".join(embed["description"] for embeds in posted for embed in embeds),
            description,
            "Split embeds must reassemble into the original description",
        )
        for body in sent:
            self.assertLessEqual(len(body["embeds"]), EMBEDS_PER_MESSAGE)
            for embed in body["embeds"]:
                self.assertLessEqual(
                    len(embed["description"]),
                    EMBED_DESCRIPTION_LIMIT,
                    f"No description may exceed the limit; got {posted[:80]!r}",
                )

    @patch("requests.post")
    def test_each_message_stays_within_embed_budget(self, mock_post) -> None:
        mock_response = MagicMock()
        mock_response.status_code = 204
        mock_post.return_value = mock_response
        payload = {
            "embeds": [
                {
                    "title": "Results",
                    "description": self._lines(EMBED_TOTAL_CHAR_LIMIT * 2),
                }
            ],
        }

        self.notifier.send_notification(payload)

        for body in (call.kwargs["json"] for call in mock_post.call_args_list):
            self.assertLessEqual(
                sum(embed_cost(embed) for embed in body["embeds"]),
                EMBED_TOTAL_CHAR_LIMIT,
            )

    @patch("requests.post")
    def test_content_only_on_first_message(self, mock_post) -> None:
        mock_response = MagicMock()
        mock_response.status_code = 204
        mock_post.return_value = mock_response
        payload = {
            "content": "**VALIDATION FAILED**",
            "embeds": [{"description": self._lines(EMBED_TOTAL_CHAR_LIMIT * 2)}],
        }

        self.notifier.send_notification(payload)

        bodies = [call.kwargs["json"] for call in mock_post.call_args_list]
        self.assertGreater(len(bodies), 1)
        self.assertEqual(bodies[0]["content"], "**VALIDATION FAILED**")
        for body in bodies[1:]:
            self.assertNotIn("content", body)

    @patch("requests.post")
    def test_description_slightly_over_limit_is_split_not_dropped(self, mock_post) -> None:
        """A 4,097-char description must be posted as split embeds, not as the original."""
        mock_response = MagicMock()
        mock_response.status_code = 204
        mock_post.return_value = mock_response
        description = self._lines(EMBED_DESCRIPTION_LIMIT + 1)
        payload = {
            "content": "**VALIDATION FAILED**",
            "embeds": [{"title": "Results", "description": description, "color": 1}],
        }

        self.notifier.send_notification(payload)

        mock_post.assert_called_once()
        embeds = mock_post.call_args.kwargs["json"]["embeds"]
        self.assertEqual(len(embeds), 2)
        self.assertEqual(
            "".join(embed["description"] for embed in embeds), description
        )
        self.assertTrue(
            all(
                len(embed["description"]) <= EMBED_DESCRIPTION_LIMIT
                for embed in embeds
            )
        )

    @patch("requests.post")
    def test_description_near_message_budget_is_split_into_embeds(self, mock_post) -> None:
        mock_response = MagicMock()
        mock_response.status_code = 204
        mock_post.return_value = mock_response
        description = self._lines(5900)
        payload = {
            "embeds": [{"title": "Results", "description": description}],
        }

        self.notifier.send_notification(payload)

        bodies = [call.kwargs["json"] for call in mock_post.call_args_list]
        self.assertEqual(
            "".join(
                embed["description"] for body in bodies for embed in body["embeds"]
            ),
            description,
        )
        self.assertTrue(
            all(
                len(embed["description"]) <= EMBED_DESCRIPTION_LIMIT
                for body in bodies
                for embed in body["embeds"]
            )
        )

    @patch("requests.post")
    def test_many_embeds_split_by_count(self, mock_post) -> None:
        mock_response = MagicMock()
        mock_response.status_code = 204
        mock_post.return_value = mock_response
        payload = {"embeds": [{"description": f"line {i}"} for i in range(EMBEDS_PER_MESSAGE + 3)]}

        self.notifier.send_notification(payload)

        bodies = [call.kwargs["json"] for call in mock_post.call_args_list]
        self.assertEqual(len(bodies), 2)
        self.assertEqual(len(bodies[0]["embeds"]), EMBEDS_PER_MESSAGE)
        self.assertEqual(len(bodies[1]["embeds"]), 3)


if __name__ == "__main__":
    unittest.main()
