# pyright: basic
"""
Tests for the discord_bot module: Ed25519 verification, the pending-post
store, and the button -> channel-select -> post-image interaction flow.
"""

import json
import time
import unittest
from unittest.mock import MagicMock

from nacl.signing import SigningKey

from iracing_league_session_auditor.modules import discord_bot

CONFIG = discord_bot.DiscordBotConfig(
    bot_token="bot-token",
    application_id="1234567890",
    public_key="",  # filled per test from a generated keypair
)


def make_config() -> tuple[discord_bot.DiscordBotConfig, SigningKey]:
    signing_key = SigningKey.generate()
    config = discord_bot.DiscordBotConfig(
        bot_token=CONFIG.bot_token,
        application_id=CONFIG.application_id,
        public_key=signing_key.verify_key.encode().hex(),
    )
    return config, signing_key


def component_interaction(custom_id: str, values: list[str] | None = None) -> dict:
    data: dict = {"custom_id": custom_id, "component_type": 2}
    if values is not None:
        data["values"] = values
        data["component_type"] = 8
    return {"type": 3, "token": "interaction-token", "data": data}


def register_session(channel_id: str = "1000") -> str:
    return discord_bot.pending_store.register(
        session_desc="Thursday GT",
        weather_url="https://example.test/forecast.json",
        channel_id=channel_id,
        use_fahrenheit=True,
    )


def make_handler(**overrides):
    kwargs = {
        "fetch": MagicMock(
            return_value={"points": [{"temp_c": 20.0}], "errors": []}
        ),
        "render": MagicMock(return_value=b"png-bytes"),
        "post_image": MagicMock(return_value=MagicMock(status_code=200, json=lambda: {"link": "https://discord.com/x"})),
        "edit_response": MagicMock(return_value=MagicMock(status_code=200)),
    }
    kwargs.update(overrides)
    return discord_bot.InteractionRequestHandler(CONFIG, **kwargs)


class TestVerifySignature(unittest.TestCase):
    def test_roundtrip(self):
        config, signing_key = make_config()
        body = json.dumps({"type": 1}).encode("utf-8")
        timestamp = "1700000000"
        signature = signing_key.sign(timestamp.encode("utf-8") + body).signature.hex()
        self.assertTrue(
            discord_bot.verify_signature(
                config.public_key, signature, timestamp, body
            )
        )

    def test_tampered_body_rejected(self):
        config, signing_key = make_config()
        body = b'{"type":1}'
        signature = signing_key.sign(b"1700000000" + body).signature.hex()
        self.assertFalse(
            discord_bot.verify_signature(
                config.public_key, signature, "1700000001", body
            )
        )
        self.assertFalse(
            discord_bot.verify_signature(
                config.public_key, signature, "1700000000", b'{"type":2}'
            )
        )

    def test_garbage_inputs_rejected(self):
        self.assertFalse(
            discord_bot.verify_signature("zz", "zz", "0", b"{}")
        )
        self.assertFalse(
            discord_bot.verify_signature(
                make_config()[0].public_key, "00" * 64, "0", b"{}"
            )
        )


class TestPendingStore(unittest.TestCase):
    def test_register_and_get(self):
        token = register_session()
        item = discord_bot.pending_store.get(token)
        self.assertIsNotNone(item)
        assert item is not None
        self.assertEqual(item.session_desc, "Thursday GT")
        self.assertEqual(item.channel_id, "1000")
        self.assertTrue(item.use_fahrenheit)

    def test_expiry(self):
        token = discord_bot.pending_store.register(
            "s", "https://u", "1", False, now=1000.0
        )
        self.assertIsNotNone(discord_bot.pending_store.get(token, now=1001.0))
        later = 1000.0 + discord_bot.PENDING_TTL_SECONDS + 1
        self.assertIsNone(discord_bot.pending_store.get(token, now=later))

    def test_custom_id_within_discord_limit(self):
        components = discord_bot.weather_button_components(
            "Thursday GT", "https://u", "1", False
        )
        custom_id = components[0]["components"][0]["custom_id"]
        self.assertLessEqual(len(custom_id), 100)


class TestInteractionFlow(unittest.TestCase):
    def setUp(self):
        self.handler = make_handler()

    def test_ping(self):
        response, deferred = self.handler.handle({"type": 1})
        self.assertEqual(response, {"type": 1})
        self.assertIsNone(deferred)

    def test_button_returns_channel_picker_with_default(self):
        token = register_session(channel_id="4242")
        response, deferred = self.handler.handle(
            component_interaction(f"{discord_bot.BUTTON_PREFIX}{token}")
        )
        self.assertIsNone(deferred)
        self.assertEqual(response["type"], discord_bot.MESSAGE)
        data = response["data"]
        self.assertEqual(data["flags"], discord_bot.EPHEMERAL)

        select = data["components"][0]["components"][0]
        self.assertEqual(select["type"], 8)
        self.assertEqual(select["custom_id"], f"{discord_bot.SELECT_PREFIX}{token}")
        self.assertEqual(
            select["default_values"], [{"type": "channel", "id": "4242"}]
        )
        self.assertEqual(select["channel_types"], discord_bot.CHANNEL_TYPES_TEXT_LIKE)

        here, cancel = data["components"][1]["components"]
        self.assertEqual(here["custom_id"], f"{discord_bot.HERE_PREFIX}{token}")
        self.assertEqual(cancel["custom_id"], f"{discord_bot.CANCEL_PREFIX}{token}")

    def test_button_expired_token(self):
        response, deferred = self.handler.handle(
            component_interaction(f"{discord_bot.BUTTON_PREFIX}deadbeef")
        )
        self.assertIsNone(deferred)
        self.assertEqual(response["type"], discord_bot.MESSAGE)
        self.assertNotIn("components", response["data"])

    def _run_deferred(self, custom_id: str, values=None):
        response, deferred = self.handler.handle(
            component_interaction(custom_id, values)
        )
        # Deferred-update ACK must be bare: no data, no flags.
        self.assertEqual(response, {"type": discord_bot.DEFERRED_UPDATE_MESSAGE})
        assert deferred is not None
        deferred()

    def test_select_posts_to_chosen_channel(self):
        token = register_session(channel_id="1000")
        self._run_deferred(f"{discord_bot.SELECT_PREFIX}{token}", values=["9999"])
        self.handler.post_image.assert_called_once()
        args = self.handler.post_image.call_args
        self.assertEqual(args[0][1], "9999")
        self.assertEqual(args[0][2], b"png-bytes")

    def test_empty_select_falls_back_to_current_channel(self):
        token = register_session(channel_id="1000")
        self._run_deferred(f"{discord_bot.SELECT_PREFIX}{token}", values=[])
        args = self.handler.post_image.call_args
        self.assertEqual(args[0][1], "1000")

    def test_here_button_posts_to_current_channel(self):
        token = register_session(channel_id="1000")
        self._run_deferred(f"{discord_bot.HERE_PREFIX}{token}")
        args = self.handler.post_image.call_args
        self.assertEqual(args[0][1], "1000")

    def test_confirmation_edit_uses_message_fields_not_callback(self):
        token = register_session()
        self._run_deferred(f"{discord_bot.HERE_PREFIX}{token}")
        body = self.handler.edit_response.call_args[0][2]
        # PATCH @original takes message fields, not {type, data}
        self.assertNotIn("type", body)
        self.assertNotIn("data", body)
        # Ephemerality persists from the deferred response; edits must not
        # attempt to set flags.
        self.assertNotIn("flags", body)
        self.assertIn("embeds", body)

    def test_cancel_is_ephemeral_noop(self):
        response, deferred = self.handler.handle(
            component_interaction(f"{discord_bot.CANCEL_PREFIX}tok")
        )
        self.assertIsNone(deferred)
        self.assertEqual(response["data"]["flags"], discord_bot.EPHEMERAL)
        self.handler.post_image.assert_not_called()

    def test_expired_deferred_post_reports_without_posting(self):
        response, deferred = self.handler.handle(
            component_interaction(f"{discord_bot.HERE_PREFIX}deadbeef")
        )
        self.assertIsNone(deferred)
        self.assertEqual(response["type"], discord_bot.MESSAGE)
        self.handler.post_image.assert_not_called()

    def test_forecast_failure_reports_without_posting(self):
        handler = make_handler(
            fetch=MagicMock(return_value={"points": [], "errors": ["fetch failed: 403"]})
        )
        token = register_session()
        response, deferred = handler.handle(
            component_interaction(f"{discord_bot.HERE_PREFIX}{token}")
        )
        assert deferred is not None
        deferred()
        handler.post_image.assert_not_called()
        edit_body = handler.edit_response.call_args[0][2]
        self.assertIn("403", edit_body["embeds"][0]["description"])

    def test_post_failure_reports_error(self):
        handler = make_handler(
            post_image=MagicMock(return_value=MagicMock(status_code=403, text="Missing Permissions"))
        )
        token = register_session()
        response, deferred = handler.handle(
            component_interaction(f"{discord_bot.HERE_PREFIX}{token}")
        )
        assert deferred is not None
        deferred()
        edit_body = handler.edit_response.call_args[0][2]
        self.assertIn("Failed", edit_body["embeds"][0]["description"])


class TestInteractionsServer(unittest.TestCase):
    """End-to-end HTTP path of the interactions endpoint (no Discord)."""

    def setUp(self):
        self.config, self.signing_key = make_config()
        self.server = discord_bot.serve_interactions(
            self.config, host="127.0.0.1", port=0
        )
        self.url = f"http://127.0.0.1:{self.server.server_port}/"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()

    def _post(self, body: bytes, signature: str = "", timestamp: str = "1700000000"):
        import requests

        return requests.post(
            self.url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "X-Signature-Ed25519": signature,
                "X-Signature-Timestamp": timestamp,
            },
            timeout=5,
        )

    def test_unsigned_request_rejected(self):
        response = self._post(json.dumps({"type": 1}).encode("utf-8"))
        self.assertEqual(response.status_code, 401)

    def test_signed_ping_pongs(self):
        body = json.dumps({"type": 1}).encode("utf-8")
        signature = self.signing_key.sign(
            b"1700000000" + body
        ).signature.hex()
        response = self._post(body, signature=signature)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"type": 1})


if __name__ == "__main__":
    unittest.main()
