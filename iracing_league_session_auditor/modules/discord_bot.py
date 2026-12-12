"""
Discord interactions support for weather forecast posting.

The audit notification includes a "Post Weather Forecast" button. Clicking it
asks Discord (via the app's interactions endpoint) which channel the forecast
timeline image should be posted to, defaulting to the channel the audit
result was posted in.

This module provides:

* ``weather_button_components`` — the button to attach to the audit payload
  (registers the session in a pending-post store keyed by the button token).
* ``InteractionRequestHandler`` — request handling: Ed25519 signature
  verification, the button/select/cancel flow, and the deferred work that
  fetches the forecast, renders the chart, and posts the image.
* ``serve_interactions`` — a threaded HTTP server exposing the endpoint.

Requirements: the webhook that posts audit results must be owned by the same
Discord application that owns the interactions endpoint, and the bot must be
a member of the target channel with View Channel, Send Messages and Attach
Files permissions.
"""

import json
import logging
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional

import requests
from nacl.signing import VerifyKey
from nacl.exceptions import BadSignatureError

from . import weather_chart, weather_forecast

log = logging.getLogger(__name__)

DISCORD_API_BASE = "https://discord.com/api/v10"
REQUEST_TIMEOUT_SECONDS = 15.0

# Interaction response types
PONG = 1
MESSAGE = 4
DEFERRED_UPDATE_MESSAGE = 6

EPHEMERAL = 64  # MessageFlags.EPHEMERAL

# custom_id prefixes (Discord caps custom_id at 100 characters)
BUTTON_PREFIX = "wf:"
SELECT_PREFIX = "wf_sel:"
HERE_PREFIX = "wf_here:"
CANCEL_PREFIX = "wf_cancel:"

# How long a posted audit message keeps its working weather button.
PENDING_TTL_SECONDS = 7 * 24 * 3600

CHANNEL_TYPES_TEXT_LIKE = [0, 5]  # GUILD_TEXT, GUILD_ANNOUNCEMENT


@dataclass
class DiscordBotConfig:
    """Credentials needed to run the interactions endpoint and post images."""

    bot_token: str
    application_id: str
    public_key: str

    @classmethod
    def from_env(cls, environ: dict[str, str]) -> Optional["DiscordBotConfig"]:
        token = environ.get("DISCORD_BOT_TOKEN")
        application_id = environ.get("DISCORD_APPLICATION_ID")
        public_key = environ.get("DISCORD_PUBLIC_KEY")
        if not all([token, application_id, public_key]):
            return None
        return cls(
            bot_token=token,
            application_id=application_id,
            public_key=public_key,
        )


@dataclass
class PendingWeatherPost:
    """Session context a weather button's interaction resolves against."""

    session_desc: str
    weather_url: str
    channel_id: str
    use_fahrenheit: bool
    expires_at: float


class PendingStore:
    """Thread-safe token -> session context store with TTL pruning."""

    def __init__(self, ttl_seconds: float = PENDING_TTL_SECONDS):
        self.ttl_seconds = ttl_seconds
        self._items: dict[str, PendingWeatherPost] = {}
        self._lock = threading.Lock()

    def register(
        self,
        session_desc: str,
        weather_url: str,
        channel_id: str,
        use_fahrenheit: bool,
        now: float | None = None,
    ) -> str:
        import uuid

        now = time.time() if now is None else now
        token = uuid.uuid4().hex
        with self._lock:
            self._prune(now)
            self._items[token] = PendingWeatherPost(
                session_desc=session_desc,
                weather_url=weather_url,
                channel_id=channel_id,
                use_fahrenheit=use_fahrenheit,
                expires_at=now + self.ttl_seconds,
            )
        return token

    def get(self, token: str, now: float | None = None) -> Optional[PendingWeatherPost]:
        now = time.time() if now is None else now
        with self._lock:
            item = self._items.get(token)
            if item is not None and item.expires_at <= now:
                self._items.pop(token, None)
                return None
            return item

    def _prune(self, now: float) -> None:
        expired = [k for k, v in self._items.items() if v.expires_at <= now]
        for key in expired:
            del self._items[key]


pending_store = PendingStore()


def weather_button_components(
    session_desc: str,
    weather_url: str,
    channel_id: str,
    use_fahrenheit: bool,
) -> list[dict]:
    """
    Build the components array adding a weather-post button to a message.

    The session context is registered in the module-level pending store; the
    returned custom_id token resolves back to it when a user clicks.
    """
    token = pending_store.register(
        session_desc=session_desc,
        weather_url=weather_url,
        channel_id=channel_id,
        use_fahrenheit=use_fahrenheit,
    )
    return [
        {
            "type": 1,  # ACTION_ROW
            "components": [
                {
                    "type": 2,  # BUTTON
                    "style": 1,  # Primary
                    "label": "Post Weather Forecast",
                    "emoji": {"name": "🌦"},
                    "custom_id": f"{BUTTON_PREFIX}{token}",
                }
            ],
        }
    ]


def verify_signature(
    public_key_hex: str,
    signature_hex: str,
    timestamp: str,
    body: bytes,
) -> bool:
    """
    Verify Discord's Ed25519 signature.

    Discord signs the UTF-8 timestamp bytes followed by the raw request body;
    the application's public key and the signature are both hex-encoded.
    """
    try:
        verify_key = VerifyKey(bytes.fromhex(public_key_hex))
        verify_key.verify(
            timestamp.encode("utf-8") + body, bytes.fromhex(signature_hex)
        )
        return True
    except (BadSignatureError, ValueError, TypeError):
        return False


def _embed_message_body(title: str, description: str) -> dict:
    """
    Message fields for an embed-only edit (PATCH @original).

    No ``flags``: editing an interaction response keeps the ephemerality set
    on the original response, and message edits do not permit setting flags.
    """
    return {"embeds": [{"title": title, "description": description}]}


def _ephemeral_embed_response(title: str, description: str) -> dict:
    """Immediate interaction callback wrapping an ephemeral embed message."""
    body = _embed_message_body(title, description)
    body["flags"] = EPHEMERAL
    return {"type": MESSAGE, "data": body}


class InteractionRequestHandler:
    """
    Discord interaction dispatcher.

    ``handle`` returns the JSON response that must be sent within 3 seconds
    and an optional zero-argument callable carrying the slow work (fetch
    forecast, render chart, post image) to run after the response has been
    flushed.
    """

    def __init__(
        self,
        config: DiscordBotConfig,
        fetch: Callable[[str], dict] = weather_forecast.fetch_forecast,
        render: Callable[..., bytes] = weather_chart.render_forecast_chart,
        post_image: Optional[Callable[..., requests.Response]] = None,
        edit_response: Optional[Callable[..., requests.Response]] = None,
    ):
        self.config = config
        self.fetch = fetch
        self.render = render
        self.post_image = post_image or self._post_image
        self.edit_response = edit_response or self._edit_response

    # -- dispatch ---------------------------------------------------------

    def handle(self, payload: dict) -> tuple[dict, Callable[[], None] | None]:
        """
        Return ``(response, deferred)`` for an interaction payload.

        ``deferred`` is ``None`` unless slow work (fetch/render/post) is
        queued, in which case the caller MUST run it after flushing the
        response.
        """
        if payload.get("type") == 1:  # PING
            return {"type": PONG}, None
        if payload.get("type") != 3:  # MESSAGE_COMPONENT
            return {"type": PONG}, None

        data = payload.get("data") or {}
        custom_id = data.get("custom_id") or ""

        if custom_id.startswith(BUTTON_PREFIX):
            return self._handle_button(custom_id[len(BUTTON_PREFIX) :]), None
        if custom_id.startswith(SELECT_PREFIX):
            token = custom_id[len(SELECT_PREFIX) :]
            values = data.get("values") or []
            return self._defer_post(payload, token, values[0] if values else None)
        if custom_id.startswith(HERE_PREFIX):
            return self._defer_post(payload, custom_id[len(HERE_PREFIX) :], None)
        if custom_id.startswith(CANCEL_PREFIX):
            return (
                _ephemeral_embed_response("Weather forecast", "Not posted."),
                None,
            )
        return (
            _ephemeral_embed_response(
                "Unknown action", "This button is no longer recognized."
            ),
            None,
        )

    # -- flow -------------------------------------------------------------

    def _handle_button(self, token: str) -> dict:
        item = pending_store.get(token)
        if item is None:
            return _ephemeral_embed_response(
                "Weather forecast unavailable",
                "This forecast link has expired. Re-run the audit to post a "
                "new report with a working button.",
            )
        return {
            "type": MESSAGE,
            "data": {
                "flags": EPHEMERAL,
                "embeds": [
                    {
                        "title": "Post weather forecast",
                        "description": (
                            f"Which channel should the weather timeline for "
                            f"**{item.session_desc}** be posted to?\n"
                            f"Default: <#{item.channel_id}>"
                        ),
                    }
                ],
                "components": [
                    {
                        "type": 1,
                        "components": [
                            {
                                "type": 8,  # CHANNEL_SELECT
                                "custom_id": f"{SELECT_PREFIX}{token}",
                                "channel_types": CHANNEL_TYPES_TEXT_LIKE,
                                "placeholder": "Choose a channel…",
                                "default_values": [
                                    {"type": "channel", "id": item.channel_id}
                                ],
                            }
                        ],
                    },
                    {
                        "type": 1,
                        "components": [
                            {
                                "type": 2,
                                "style": 3,  # Success
                                "label": "Post to current channel",
                                "custom_id": f"{HERE_PREFIX}{token}",
                            },
                            {
                                "type": 2,
                                "style": 4,  # Danger
                                "label": "Cancel",
                                "custom_id": f"{CANCEL_PREFIX}{token}",
                            },
                        ],
                    },
                ],
            },
        }

    def _defer_post(
        self, payload: dict, token: str, channel_id: str | None
    ) -> tuple[dict, Callable[[], None] | None]:
        item = pending_store.get(token)
        if item is None:
            return (
                _ephemeral_embed_response(
                    "Weather forecast unavailable",
                    "This forecast link has expired. Re-run the audit to post "
                    "a new report with a working button.",
                ),
                None,
            )
        target = channel_id or item.channel_id
        deferred = lambda: self._post_forecast(payload, item, target)
        # A flagless deferred update ACKs the component; the message being
        # edited is already ephemeral (set by the picker response), and that
        # state carries over to the later PATCH @original edit.
        return ({"type": DEFERRED_UPDATE_MESSAGE}, deferred)

    def _post_forecast(
        self, payload: dict, item: PendingWeatherPost, channel_id: str
    ) -> None:
        forecast = self.fetch(item.weather_url)
        points = forecast.get("points") or []
        if not points:
            reason = "; ".join(forecast.get("errors") or []) or "empty forecast"
            self.edit_response(
                self.config,
                payload["token"],
                _embed_message_body(
                    "Weather forecast unavailable",
                    f"Could not fetch the forecast for **{item.session_desc}** ({reason}).",
                ),
            )
            return

        png = self.render(
            points,
            title=f"Weather forecast — {item.session_desc}",
            use_fahrenheit=item.use_fahrenheit,
        )
        filename = "weather_forecast.png"
        response = self.post_image(
            self.config,
            channel_id,
            png,
            filename,
            f"Weather forecast timeline for **{item.session_desc}**",
        )
        if response.status_code in (200, 201):
            message_link = response.json().get("link", "")
            note = f"Posted to <#{channel_id}>" + (f": {message_link}" if message_link else "")
        else:
            note = (
                f"Failed to post to <#{channel_id}>: "
                f"HTTP {response.status_code} {response.text[:200]}"
            )
        self.edit_response(
            self.config, payload["token"], _embed_message_body("Weather forecast", note)
        )

    # -- Discord REST -------------------------------------------------------

    def _post_image(
        self,
        config: DiscordBotConfig,
        channel_id: str,
        png: bytes,
        filename: str,
        caption: str,
    ) -> requests.Response:
        return requests.post(
            f"{DISCORD_API_BASE}/channels/{channel_id}/messages",
            headers={"Authorization": f"Bot {config.bot_token}"},
            data={"content": caption, "allowed_mentions": json.dumps({"parse": []})},
            files={"file": (filename, png, "image/png")},
            timeout=REQUEST_TIMEOUT_SECONDS,
        )

    def _edit_response(
        self, config: DiscordBotConfig, interaction_token: str, body: dict
    ) -> requests.Response:
        return requests.patch(
            f"{DISCORD_API_BASE}/webhooks/{config.application_id}/{interaction_token}"
            "/messages/@original",
            headers={"Authorization": f"Bot {config.bot_token}"},
            json=body,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )


def make_http_handler(
    config: DiscordBotConfig,
    handler_factory: Callable[..., InteractionRequestHandler] = InteractionRequestHandler,
):
    """Build a BaseHTTPRequestHandler class bound to ``config``."""

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length)
            signature = self.headers.get("X-Signature-Ed25519") or ""
            timestamp = self.headers.get("X-Signature-Timestamp") or ""

            if not verify_signature(config.public_key, signature, timestamp, body):
                log.warning("Rejected interaction with bad signature")
                self.send_response(401)
                self.end_headers()
                return

            try:
                payload = json.loads(body)
            except ValueError:
                self.send_response(400)
                self.end_headers()
                return

            handler = handler_factory(config)
            response, deferred = handler.handle(payload)
            self._respond(response)
            if deferred is not None:
                deferred()

        def _respond(self, response: dict) -> None:
            encoded = json.dumps(response).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            log.debug("interactions: " + format % args)

    return _Handler


def serve_interactions(
    config: DiscordBotConfig, host: str = "0.0.0.0", port: int = 8090
) -> ThreadingHTTPServer:
    """
    Start the interactions HTTP server in a background thread.

    Serves plain HTTP; Discord requires a public HTTPS interactions
    endpoint, so run it behind a TLS reverse proxy or tunnel and register
    the proxy's HTTPS URL with the application.
    """
    server = ThreadingHTTPServer(
        (host, port), make_http_handler(config)
    )
    thread = threading.Thread(
        target=server.serve_forever, name="discord-interactions", daemon=True
    )
    thread.start()
    log.info(f"Discord interactions endpoint listening on {host}:{port}")
    return server
