import copy
import json
import requests
import logging
from typing import Any

log = logging.getLogger(__name__)

# Discord webhook/embed limits (https://discord.com/resources/docs/reference/Variable-Limit)
EMBED_TITLE_LIMIT = 256
EMBED_DESCRIPTION_LIMIT = 4096
EMBEDS_PER_MESSAGE = 10
EMBED_TOTAL_CHAR_LIMIT = 6000


def chunk_text(text: str, limit: int) -> list[str]:
    """
    Split text into chunks of at most ``limit`` characters.

    Chunks are cut on line boundaries where possible; a single line longer than
    ``limit`` is hard-split. Joining the chunks reproduces ``text`` exactly.
    """
    if len(text) <= limit:
        return [text]

    chunks: list[str] = []
    current = ""
    for line in text.splitlines(keepends=True):
        while len(line) > limit:
            if current:
                chunks.append(current)
                current = ""
            chunks.append(line[:limit])
            line = line[limit:]
        if current and len(current) + len(line) > limit:
            chunks.append(current)
            current = line
        else:
            current += line
    if current:
        chunks.append(current)
    return chunks


def embed_cost(embed: dict) -> int:
    """Character count Discord bills against the per-message embed budget."""
    cost = len(embed.get("title") or "") + len(embed.get("description") or "")
    footer = embed.get("footer") or {}
    cost += len(footer.get("text") or "") if isinstance(footer, dict) else 0
    for field in embed.get("fields") or []:
        cost += len(field.get("name") or "") + len(field.get("value") or "")
    return cost


def continuation_title(title: str) -> str:
    """Title for an embed carrying the tail of an oversized description."""
    suffix = " (cont.)"
    if len(title) + len(suffix) > EMBED_TITLE_LIMIT:
        return title[: EMBED_TITLE_LIMIT - len(suffix) - 1] + "…" + suffix
    return title + suffix


def split_embeds(embeds: list[dict]) -> list[list[dict]]:
    """
    Re-pack embeds into messages that satisfy Discord's embed limits.

    Descriptions longer than ``EMBED_DESCRIPTION_LIMIT`` are split across
    continuation embeds; groups of embeds are split across messages once the
    per-message character budget or embed count is exhausted.
    """
    messages: list[list[dict]] = []
    current: list[dict] = []
    cost = 0

    def start_message() -> None:
        nonlocal current, cost
        if current:
            messages.append(current)
        current = []
        cost = 0

    def append(embed: dict) -> None:
        nonlocal cost
        if current and (
            len(current) >= EMBEDS_PER_MESSAGE
            or cost + embed_cost(embed) > EMBED_TOTAL_CHAR_LIMIT
        ):
            start_message()
        current.append(embed)
        cost += embed_cost(embed)

    for embed in embeds:
        chunks: list[str] = []
        if "description" in embed:
            chunks = chunk_text(embed["description"] or "", EMBED_DESCRIPTION_LIMIT)
            head = copy.copy(embed)
            head["description"] = chunks[0]
        else:
            head = embed
        append(head)

        for chunk in chunks[1:]:
            tail: dict = {"description": chunk}
            if embed.get("title"):
                tail["title"] = continuation_title(embed["title"])
            if "color" in embed:
                tail["color"] = embed["color"]
            append(tail)

    if current:
        messages.append(current)
    return messages


def split_payload(payload: dict) -> list[dict]:
    """
    Split a webhook payload into payloads Discord will accept.

    Payloads without embeds, and payloads whose embeds already fit, are
    returned unchanged as a single message. Top-level keys (``content``,
    ``username``, ...) stay on the first message only.
    """
    embeds = payload.get("embeds")
    if not embeds or len(embeds) == 0:
        return [payload]

    messages = split_embeds(embeds)
    if len(messages) == 1 and messages[0] == embeds:
        return [payload]

    payloads = [{**payload, "embeds": messages[0]}]
    for message in messages[1:]:
        rest = {k: v for k, v in payload.items() if k != "content"}
        rest["embeds"] = message
        payloads.append(rest)
    return payloads


class Notifier:
    def __init__(self, webhook_url: str):
        self.webhook_url: str = webhook_url

    def send_notification(
        self, payload: dict[str, Any], files: dict[str, bytes] | None = None
    ):
        """
        Send a webhook payload, optionally attaching files.

        When ``files`` (filename -> contents) is given, the final message of
        the post is sent as a single multipart execute carrying that message's
        JSON plus the attachments, so ``attachment://`` image URLs in its
        embeds resolve. Multipart parts are named ``files[0]``, ``files[1]``,
        ... with the real filename in the part headers (Discord reference:
        "Image Formatting").
        """
        log.info(f"Sending notification to {self.webhook_url}: {payload}")
        chunks = split_payload(payload)
        responses = []
        for index, chunk in enumerate(chunks):
            if files and index == len(chunks) - 1:
                responses.append(self._post_multipart(chunk, files))
            else:
                responses.append(self._post(chunk))
        return responses[-1] if responses else None

    def _post_multipart(self, payload: dict, files: dict[str, bytes]):
        form_files = {
            f"files[{index}]": (filename, data, "image/png")
            for index, (filename, data) in enumerate(files.items())
        }
        wh_response = requests.post(
            self.webhook_url, data={"payload_json": json.dumps(payload)}, files=form_files
        )
        if wh_response.status_code == 204:
            log.info(
                f"Results with {len(files)} attachment(s) sent to Discord successfully."
            )
        else:
            log.error(
                f"Failed to send results to Discord: {wh_response.status_code} - {wh_response.text}"
            )
        return wh_response

    def _post(self, payload: dict):
        headers = {"Content-Type": "application/json"}
        wh_response = requests.post(self.webhook_url, json=payload, headers=headers)
        if wh_response.status_code == 204:
            log.info("Results sent to Discord successfully.")
        else:
            log.error(
                f"Failed to send results to Discord: {wh_response.status_code} - {wh_response.text}"
            )
        return wh_response
