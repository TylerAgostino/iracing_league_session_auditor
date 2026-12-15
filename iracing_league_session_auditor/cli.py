#!/usr/bin/env python3
# pyright: basic
"""
CLI entry point for iRacing League Session Auditor
"""

import argparse
import logging
import os
import time

from . import (
    Notifier,
    SessionDefinition,
    SessionValidator,
    StateManager,
    iRacingAPIHandler,
)
from .modules import weather_chart, weather_forecast

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

WEATHER_IMAGE_ENV = "POST_WEATHER_IMAGE"
WEATHER_IMAGE_FILENAME = "weather_forecast.png"


def weather_image_enabled() -> bool:
    """The forecast image is on by default; POST_WEATHER_IMAGE=false disables it globally."""
    return os.environ.get(WEATHER_IMAGE_ENV, "true").strip().lower() not in (
        "false",
        "0",
        "no",
        "off",
    )


def build_weather_image(session: SessionDefinition) -> bytes | None:
    """
    Render the session's weather forecast timeline as PNG bytes.

    Returns ``None`` when the session has no forecast or anything goes wrong
    (fetch, decode, render): the weather image is best-effort and must never
    block or fail an audit post.
    """
    weather = session.get("weather")
    weather_url = weather.get("weather_url") if isinstance(weather, dict) else None
    if not isinstance(weather_url, str) or not weather_url:
        logger.warning("Session has no weather_url; weather image skipped")
        return None
    forecast = weather_forecast.fetch_forecast(weather_url)
    points = forecast.get("points") or []
    events = forecast.get("events") or []
    if not points and not events:
        logger.warning(
            f"Weather forecast unusable: {forecast.get('errors') or 'no data points'}"
        )
        raw_head = forecast.get("raw_head")
        if raw_head:
            # Documents of unknown shape are identified from the body head
            # in the log.
            logger.warning(f"Forecast body head: {raw_head}")
        return None
    session_desc = (
        session.get("session_desc") or session.get("session_name") or "unknown session"
    )
    schedule = weather_forecast.session_schedule(session)
    try:
        if not points:
            # Session-configured event timeline: conditions over time, no
            # value forecast; temperature/humidity are constants shown as a
            # header line.
            return weather_chart.render_weather_timeline_chart(
                events,
                title=f"Weather timeline - {session_desc}",
                header=_timeline_header(session),
                schedule=schedule,
                start_clock_hour=weather_forecast.session_start_clock_hour(session),
                clock_multiplier=weather_forecast.session_clock_multiplier(session),
            )
        return weather_chart.render_forecast_chart(
            points,
            title=f"Weather forecast - {session_desc}",
            use_fahrenheit=weather_forecast.session_uses_fahrenheit(session),
            schedule=schedule,
            clock_multiplier=weather_forecast.session_clock_multiplier(session),
        )
    except Exception as exc:
        logger.warning(f"Failed to render weather chart: {exc}")
        return None


def _timeline_header(session: SessionDefinition) -> str:
    """
    Constant-conditions line for the timeline chart header.

    Event-timeline (``weather_id == "LOCAL"``) sessions configure static
    temperature and humidity on the session weather block; both temperature
    units are shown, and a session running with time acceleration states
    its multiplier. Missing fields are simply left out.
    """
    weather = session.get("weather")
    weather = weather if isinstance(weather, dict) else {}
    parts: list[str] = []
    temp_value = weather.get("temp_value")
    if isinstance(temp_value, (int, float)) and not isinstance(temp_value, bool):
        if weather_forecast.session_uses_fahrenheit(session):
            temp_f, temp_c = temp_value, (temp_value - 32) * 5.0 / 9.0
        else:
            temp_c, temp_f = temp_value, temp_value * 9.0 / 5.0 + 32.0
        parts.append(f"Temp {temp_f:.0f}°F / {temp_c:.1f}°C")
    humidity = weather.get("rel_humidity")
    if isinstance(humidity, (int, float)) and not isinstance(humidity, bool):
        parts.append(f"Humidity {humidity:.0f}%")
    multiplier = weather_forecast.session_clock_multiplier(session)
    if multiplier != 1.0:
        parts.append(f"{multiplier:g}x time acceleration")
    return "    •    ".join(parts)


def _session_state_id(session: SessionDefinition) -> str:
    """
    Unique, stable key for one session's audit state.

    ``launch_at`` is not unique: a league can schedule several sessions that
    start at the same instant (multiclass, or two groups with the same start).
    Keying state by ``launch_at`` makes those sessions share a single entry,
    so each poll one session's hash overwrites the other's and both look
    changed - re-posting every session at that start time, on every poll. The
    iRacing session id is unique and stable, so prefer it; a time change is
    still caught because ``launch_at`` remains part of the content hash.
    """
    for field in ("private_session_id", "session_id"):
        value = session.get(field)
        if value not in (None, ""):
            return str(value)
    return str(session["launch_at"])


def run_validation(
    league_id: int,
    expectations_path: str | None = None,
    state_path: str = "state.json",
    webhook_url: str | None = None,
    force: bool = False,
    username: str | None = None,
    password: str | None = None,
    client_id: str = "session-auditor",
    client_secret: str | None = None,
    redirect_uri: str = "http://127.0.0.1:0/callback",
    use_password_flow: bool = False,
) -> None:
    """
    Run the session validation process.

    Args:
        league_id: iRacing league ID
        expectations_path: Path to the JSON file containing expectations
        state_path: Path to the JSON file for storing state
        webhook_url: URL of the webhook to send results to
        force: If True, force re-validation of all sessions
        username: iRacing account email (required for password flow)
        password: iRacing account password (required for password flow)
        client_id: OAuth client ID (required for OAuth flows)
        client_secret: OAuth client secret (required for OAuth flows)
        redirect_uri: OAuth redirect URI
        use_password_flow: If True, use Password Limited Flow; otherwise use Authorization Code Flow
    """
    api_handler = iRacingAPIHandler(
        email=username,
        password=password,
        client_id=client_id,
        client_secret=client_secret,
        redirect_uri=redirect_uri,
        use_password_flow=use_password_flow,
    )
    sessions: list[SessionDefinition] = api_handler.get_joinable_sessions_for_league(
        league_id
    )
    logger.info(f"Found {len(sessions)} sessions for league ID {league_id}")
    with StateManager(state_path) as state_manager:
        for session in sessions:
            assert isinstance(session, dict)
            id: str = _session_state_id(session)
            hash = api_handler.session_hash(session)
            if state_manager.item_changed(id, hash) or force:
                if expectations_path:
                    validator = SessionValidator(
                        session, expectations_path=expectations_path
                    )
                else:
                    validator = SessionValidator(session)

                output = validator.format_validation_results()
                logger.info(
                    f"\n\n\n\nValidation results for session {session.get('session_desc', id)}:\n{output}"
                )
                if webhook_url:
                    webhook_content = {
                        "content": "",
                        "embeds": [
                            {
                                "title": f"Validation results for session {session.get('session_desc', id)}",
                                "description": output,
                                "color": 65280 if validator.exact_match() else 16711680,
                            }
                        ],
                    }
                    files = None
                    if weather_image_enabled():
                        image = build_weather_image(session)
                        if image:
                            # Referenced by the multipart post, so the image
                            # renders inside the audit message itself.
                            webhook_content["embeds"].append(
                                {
                                    "image": {
                                        "url": f"attachment://{WEATHER_IMAGE_FILENAME}"
                                    }
                                }
                            )
                            files = {WEATHER_IMAGE_FILENAME: image}
                    notifier = Notifier(webhook_url)
                    _ = notifier.send_notification(webhook_content, files=files)


def main():
    """
    Main entry point for the CLI application.

    Returns:
        int: Exit code (0 for success, non-zero for errors)
    """
    arg_parser = argparse.ArgumentParser(
        description="iRacing League Session Auditor CLI"
    )
    _ = arg_parser.add_argument(
        "--league-id", type=int, required=True, help="iRacing league ID", default=0
    )

    # OAuth credentials
    _ = arg_parser.add_argument(
        "--client-id",
        type=str,
        default="session-auditor",
        help="OAuth client ID (env: IRACING_CLIENT_ID, default: session-auditor)",
    )
    _ = arg_parser.add_argument(
        "--client-secret",
        type=str,
        help="OAuth client secret (env: IRACING_CLIENT_SECRET) - optional for auth code flow",
    )
    _ = arg_parser.add_argument(
        "--redirect-uri",
        type=str,
        default="http://127.0.0.1:0/callback",
        help="OAuth redirect URI (env: IRACING_REDIRECT_URI, default: http://127.0.0.1:0/callback)",
    )

    # Password Limited Flow uses environment variables only for security
    # IRACING_USERNAME and IRACING_PASSWORD should be set via environment
    _ = arg_parser.add_argument(
        "--use-password-flow",
        action="store_true",
        default=False,
        help="Use Password Limited Flow instead of Authorization Code Flow (env: IRACING_USE_PASSWORD_FLOW)",
    )
    _ = arg_parser.add_argument(
        "--expectations-path",
        type=str,
        default=None,
        help="Path to the JSON file containing expectations",
    )
    _ = arg_parser.add_argument(
        "--state-path",
        type=str,
        default="state.json",
        help="Path to the JSON file for storing state",
    )
    _ = arg_parser.add_argument(
        "--webhook-url",
        type=str,
        default=None,
        help="URL of the webhook to send results to",
    )
    _ = arg_parser.add_argument(
        "--keep-alive",
        action="store_true",
        default=False,
        help="Keep the application running and validate periodically",
    )
    _ = arg_parser.add_argument(
        "--force",
        action="store_true",
        default=False,
        help="Force re-validation of all sessions",
    )
    _ = arg_parser.add_argument(
        "--interval",
        type=int,
        default=3600,
        help="Interval in seconds between validation runs (if not running once)",
    )
    args = arg_parser.parse_args()

    # Determine if using password flow first
    use_password_flow = args.use_password_flow or os.environ.get(
        "IRACING_USE_PASSWORD_FLOW", ""
    ).lower() in ("true", "1", "yes")

    # Get credentials from environment variables if not provided as arguments
    # For password flow, client_id should come from args/env without default
    # For auth code flow, use 'session-auditor' as default
    if use_password_flow:
        # Password flow requires explicit client_id (no default)
        client_id = (
            args.client_id
            if args.client_id != "session-auditor"
            else os.environ.get("IRACING_CLIENT_ID")
        )
        if not client_id:
            logger.error(
                "Password Limited Flow requires explicit client_id (via --client-id or IRACING_CLIENT_ID)"
            )
            return 1
    else:
        # Auth code flow can use default
        client_id = args.client_id or os.environ.get(
            "IRACING_CLIENT_ID", "session-auditor"
        )

    client_secret = args.client_secret or os.environ.get("IRACING_CLIENT_SECRET")
    redirect_uri = args.redirect_uri or os.environ.get(
        "IRACING_REDIRECT_URI", "http://127.0.0.1:0/callback"
    )
    username = os.environ.get("IRACING_USERNAME")
    password = os.environ.get("IRACING_PASSWORD")

    # Validate credentials based on flow
    if use_password_flow:
        if not all([client_id, client_secret, username, password]):
            logger.error(
                "Password Limited Flow requires: client_id, client_secret, username, and password"
            )
            return 1

    try:
        while True:
            run_validation(
                league_id=args.league_id,
                expectations_path=args.expectations_path,
                state_path=args.state_path,
                webhook_url=args.webhook_url,
                force=args.force,
                username=username,
                password=password,
                client_id=client_id,
                client_secret=client_secret,
                redirect_uri=redirect_uri,
                use_password_flow=use_password_flow,
            )
            if not args.keep_alive:
                break
            logger.info(f"Waiting for {args.interval} seconds before next run...")
            time.sleep(args.interval)
        return 0
    except Exception as e:
        logger.error(f"Error during execution: {e}")
        import traceback

        traceback.print_exc()
        return 1


if __name__ == "__main__":
    exit(main())
