"""Centralised Telegram notification helpers for every Gaius service.

All notifications go to ONE Telegram forum group, addressed per topic via the
``-100<group>_<message_thread_id>`` syntax that :func:`send_telegram_notification`
understands. Slack and Discord have been retired; on a failed Telegram send we
fall back to a Google Chat space webhook (silent no-op until the
``NOTIFICATION_GCHAT_FALLBACK_WEBHOOK`` env/setting is configured — see
``_gchat_fallback``).

This module is the canonical home for the sender (it used to live, misnamed, in
``gaius_common.utils.slack``). Each service maps its own ``BotGroup`` logical
names onto the :class:`Topic` constants below, so existing call sites
(``send_telegram_notification(bot, BotGroup.X, msg)``) keep working unchanged —
only the destination moved.
"""

import asyncio
import html
import logging
import os
import re
import threading
import time
import traceback

import requests
import telegram
from django.conf import settings
from telegram import constants

from gaius_common.utils.alert_names import SPECS, AlertName
from gaius_common.utils.alerts import alert_fields, record_alert

# Telegram caps a text message at 4096 chars. The constant moved between
# python-telegram-bot majors (v13: ``MAX_MESSAGE_LENGTH``; v20+:
# ``constants.MessageLimit.MAX_TEXT_LENGTH``), so resolve it defensively and
# fall back to the documented hard limit.
try:
    MAX_MESSAGE_LENGTH = int(constants.MessageLimit.MAX_TEXT_LENGTH)
except AttributeError:  # python-telegram-bot < 20
    MAX_MESSAGE_LENGTH = int(getattr(constants, "MAX_MESSAGE_LENGTH", 4096))


def _truncate_for_telegram(message):
    """Guarantee a single message fits Telegram's limit.

    Keeps the head and tail and elides the middle, because for tracebacks both
    ends matter: the head carries the request/context and the tail the actual
    exception. Truncating (rather than splitting into N sends) keeps a noisy
    error log to one message and, crucially, prevents the "Message is too long"
    BadRequest that otherwise forces the Google Chat fallback.
    """
    if len(message) <= MAX_MESSAGE_LENGTH:
        return message
    marker = "\n\n[... truncated ...]\n\n"
    budget = MAX_MESSAGE_LENGTH - len(marker)
    head = budget // 2
    tail = budget - head
    return message[:head] + marker + message[-tail:]


_TELEGRAM_SAFE_ENTITIES = (
    ("&#x27;", "'"),
    ("&#39;", "'"),
    ("&quot;", '"'),
    ("&#34;", '"'),
)


def _unescape_quotes_for_telegram(message):
    for entity, char in _TELEGRAM_SAFE_ENTITIES:
        message = message.replace(entity, char)
    return message


# --- Notification group + topics -------------------------------------------
#
# Single source of truth for where notifications land. The group id can be
# overridden per environment via the NOTIFICATION_TELEGRAM_GROUP env var, but
# the topic thread ids are stable infrastructure constants and live here so we
# no longer scatter ~16 TGBOT_GROUP_* env vars across every service/chart.
#
# Read from os.environ (not django settings): this module is imported from
# services' settings modules, where django.conf.settings isn't configured yet.
NOTIFICATION_GROUP_ID = os.environ.get("NOTIFICATION_TELEGRAM_GROUP", "-1003746463771")


def _topic(thread_id):
    """Build a forum-topic chat id understood by send_telegram_notification."""
    return f"{NOTIFICATION_GROUP_ID}_{thread_id}"


class Topic:
    """message_thread_id map for group ``NOTIFICATION_GROUP_ID``.

    Tiers (for mute guidance): P1 critical, P2 high, P3 informational.
    """

    # P1 — critical (never mute)
    CRITICAL_ERRORS = _topic(3782)
    EMERGENCY = _topic(3783)
    PAYMENTS = _topic(3784)

    # P2 — high
    APP_ERRORS = _topic(3785)
    ATTACK_MONITOR = _topic(3786)
    PROTECTION_MONITOR = _topic(3787)
    CERTIFICATES = _topic(3788)
    CROWDSEC_BANS = _topic(3789)

    # P3 — informational (mute-friendly)
    USER = _topic(3790)
    UPSTREAM_MONITOR = _topic(3791)
    CDN = _topic(3792)
    SA_OPERATIONS = _topic(3793)
    TOOLS = _topic(3794)

    # Topics only some services use.
    HOST_INFO = _topic(192)
    NCCK_MONITOR = _topic(418195)


def topic_of(name):
    """Where an alert of this name goes unless the sender says otherwise."""
    spec = SPECS.get(name)
    return getattr(Topic, spec.topic.upper()) if spec else Topic.APP_ERRORS


# --- python-telegram-bot v13/v20 compatibility ------------------------------


def _ptb_is_async():
    """python-telegram-bot made Bot methods coroutines in v20."""
    return int(telegram.__version__.split(".")[0]) >= 20


def _parse_chat_id(chat_id):
    """
    Supports:
        -1001234567890
        "-1001234567890"
        "-1001234567890_74"   (forum topic / message_thread_id)

    Returns:
        (chat_id, message_thread_id)
    """

    if isinstance(chat_id, str) and "_" in chat_id:
        base_chat_id, thread_id = chat_id.split("_", 1)
        return int(base_chat_id), int(thread_id)

    return int(chat_id), None


def chat_id_of(topic):
    """Return just the integer group chat id for a Topic address.

    Topic constants encode the forum thread as ``"<group>_<thread>"``; callers
    that need to compare an *incoming* update's ``chat.id`` (the bare group id)
    — e.g. the interactive command bots — should use this instead of
    ``int(Topic.X)``, which would raise on the underscore.
    """
    base_chat_id, _ = _parse_chat_id(topic)
    return base_chat_id


def thread_id_of(topic):
    """Return the message_thread_id for a Topic address (None if not a topic)."""
    _, thread_id = _parse_chat_id(topic)
    return thread_id


def message_in_topic(message, topic):
    """True if an incoming Telegram ``message`` belongs to the given Topic.

    Used by the interactive command bots to gate which forum topic a command is
    answered in: matches BOTH the group chat id and the forum thread
    (``message_thread_id``). Safe on python-telegram-bot versions / messages
    without ``message_thread_id`` (treated as ``None``) — a command in the
    group's "General" area only matches a Topic that has no thread.
    """
    chat_id = getattr(message, "chat_id", None)
    if chat_id is None:
        chat = getattr(message, "chat", None)
        chat_id = getattr(chat, "id", None)
    thread_id = getattr(message, "message_thread_id", None)
    return chat_id == chat_id_of(topic) and thread_id == thread_id_of(topic)


def _send_once(bot, chat_id, message, parse_mode, disable_web_page_preview, timeout):
    """Send one message, compatible with python-telegram-bot v13 and v20+.

    On v20+ Bot.send_message is a coroutine and the bot must be initialized
    before use, so we drive it on a fresh event loop inside ``async with bot:``
    (the supported pattern for a standalone Bot, e.g. from a Celery worker).

    Supports Telegram forum topics automatically via ``-1001234567890_74``.
    """

    parsed_chat_id, message_thread_id = _parse_chat_id(chat_id)

    text = message
    if isinstance(text, str) and str(parse_mode or "").upper() == "HTML":
        text = _unescape_quotes_for_telegram(text)

    kwargs = {
        "chat_id": parsed_chat_id,
        "text": _truncate_for_telegram(text),
        "parse_mode": parse_mode,
    }

    if message_thread_id is not None:
        kwargs["message_thread_id"] = message_thread_id

    if not _ptb_is_async():
        kwargs["disable_web_page_preview"] = disable_web_page_preview
        kwargs["timeout"] = timeout

        bot.send_message(**kwargs)
        return

    async def _send():
        if disable_web_page_preview:
            from telegram import LinkPreviewOptions

            kwargs["link_preview_options"] = LinkPreviewOptions(is_disabled=True)

        async with bot:
            await bot.send_message(**kwargs)

    asyncio.run(_send())


# --- Long messages and formatting Telegram rejects -----------------------

# A little under Telegram's limit, which leaves room for the note on a cut one.
_PART_LENGTH = MAX_MESSAGE_LENGTH - 96
_MAX_PARTS = max(2, int(os.environ.get("NOTIFICATION_MAX_PARTS", "5") or 5))
_CUT_NOTE = "\n\n… cut here, the rest is in the console"
_PIECE = 500

# The tags Telegram knows. Anything else in angle brackets is just text.
_TAG = re.compile(
    r"<(/?)(b|strong|i|em|u|ins|s|strike|del|code|pre|a|span|tg-spoiler|tg-emoji|blockquote)"
    r"(?:\s[^<>]*)?>",
    re.IGNORECASE,
)
_ENTITY = re.compile(r"&(?:[a-zA-Z]{2,8}|#\d{1,7}|#x[0-9a-fA-F]{1,6});")
_LINK = re.compile(
    r"""<a\s[^<>]*?href=["']([^"']*)["'][^<>]*>(.*?)</a>""", re.IGNORECASE | re.DOTALL
)


def _length(text):
    """As Telegram counts it: in UTF-16 units."""
    return len(text) + sum(1 for char in text if ord(char) > 0xFFFF)


def _units(text, html_mode):
    """``text`` in pieces that may be separated: (piece, tag or None)."""
    pattern = "(%s|%s)" % (_TAG.pattern, _ENTITY.pattern)
    # Groups inside the pattern would be returned too, so walk the matches.
    position = 0
    matches = re.finditer(pattern, text, re.IGNORECASE) if html_mode else ()
    for match in [*matches, None]:
        end = match.start() if match else len(text)
        for word in re.split(r"(?<=[ \n])", text[position:end]):
            for start in range(0, len(word), _PIECE):
                yield word[start : start + _PIECE], None
        if match:
            yield match.group(0), _TAG.fullmatch(match.group(0))
            position = match.end()


def _closers(stack):
    return "".join("</%s>" % name for name, _ in reversed(stack))


def split_message(message, parse_mode=None, limit=_PART_LENGTH, max_parts=_MAX_PARTS):
    """``message`` as parts Telegram takes, broken at line ends where possible.

    In HTML no tag or entity is broken, and what is open where a part ends is
    closed there and opened again in the next. Past ``max_parts`` the middle is
    left out, as both ends of a traceback matter.
    """
    if _length(message) <= limit:
        return [message]
    html_mode = str(parse_mode or "").upper() == "HTML"
    parts = []
    # The part being built: (piece, tags open after it).
    current, opened, size, stack = [], "", 0, ()
    for piece, tag in _units(message, html_mode):
        after = stack
        if tag:
            name = tag.group(2).lower()
            if not tag.group(1):
                after = (*stack, (name, piece))
            elif stack and stack[-1][0] == name:
                after = stack[:-1]
        while current and size + _length(piece) + len(_closers(after)) > limit:
            # At the last line end, unless that would leave the part nearly empty.
            cut, seen = len(current), 0
            for index, (done, _) in enumerate(current):
                seen += _length(done)
                if done.endswith("\n") and seen >= limit // 2:
                    cut = index + 1
            open_here = current[cut - 1][1]
            parts.append(opened + "".join(done for done, _ in current[:cut]) + _closers(open_here))
            current = current[cut:]
            opened = "".join(raw for _, raw in open_here)
            size = _length(opened) + sum(_length(done) for done, _ in current)
        current.append((piece, after))
        size += _length(piece)
        stack = after
    if current:
        parts.append(opened + "".join(done for done, _ in current) + _closers(stack))
    if len(parts) > max_parts:
        parts = parts[: max_parts - 1] + parts[-1:]
        parts[-2] += _CUT_NOTE
    return parts


def plain_text(message, parse_mode):
    """``message`` as it should read once Telegram has refused its formatting."""
    mode = str(parse_mode or "").upper()
    if mode == "HTML":
        message = _LINK.sub(r"\2 (\1)", message)
        return html.unescape(_TAG.sub("", message))
    if mode.startswith("MARKDOWN"):
        return re.sub(r"\\([_*\[\]()~`>#+\-=|{}.!\\])", r"\1", message)
    return message


def send_long_message_as_reply(bot, notify_message, chat_id, parse_mode, alert=None):
    """A long notification. Every send splits one now; kept for its callers."""
    delivered = _deliver(bot, chat_id, notify_message, parse_mode, True, 35)
    record_alert(notify_message, topic=chat_id, delivered=delivered, **(alert or {}))


# --- Google Chat fallback (silent until a webhook is configured) ------------

_GCHAT_REQUEST_TIMEOUT_SECONDS = 10


def _gchat_fallback(message):
    """Last-resort delivery when Telegram is unreachable.

    Posts to a Google Chat space via an incoming-webhook URL read from
    ``settings.NOTIFICATION_GCHAT_FALLBACK_WEBHOOK`` (or the env var of the same
    name). Until that is set this is a silent no-op, so a Telegram outage
    degrades quietly rather than erroring. Never raises — it is only ever called
    from an except branch.
    """
    webhook_url = getattr(
        settings, "NOTIFICATION_GCHAT_FALLBACK_WEBHOOK", ""
    ) or os.environ.get("NOTIFICATION_GCHAT_FALLBACK_WEBHOOK", "")
    if not webhook_url:
        return False
    try:
        requests.post(
            webhook_url,
            json={"text": message},
            timeout=_GCHAT_REQUEST_TIMEOUT_SECONDS,
        )
        return True
    except Exception:
        return False


def _telegram_error_details(exc):
    """Summarise a failed Telegram send for the fallback report.

    python-telegram-bot raises typed errors (``BadRequest``, ``Forbidden`` …)
    but does not attach the raw HTTP status to the exception object, so we map
    the well-known error classes to the status Telegram returned. Returns a
    short line like ``HTTP 400 BadRequest: Can't parse entities: ...`` — the API
    status code plus the reason Telegram gave — so an operator can tell a
    message-formatting bug (400) from an auth (401/403) or rate-limit (429)
    problem at a glance instead of reading the traceback.
    """
    name = type(exc).__name__
    reason = str(exc) or repr(exc)

    # Some PTB versions (or wrapped HTTP errors) expose the code directly.
    status = None
    for attr in ("status_code", "code"):
        value = getattr(exc, attr, None)
        if isinstance(value, int):
            status = value
            break

    if status is None:
        try:
            from telegram import error as tg_error
        except Exception:
            tg_error = None
        if tg_error is not None:
            # Most specific classes first so a subclass isn't shadowed by its base.
            status_by_class = [
                ("RetryAfter", 429),
                ("Conflict", 409),
                ("Forbidden", 403),
                ("Unauthorized", 401),
                ("InvalidToken", 401),
                ("ChatMigrated", 400),
                ("BadRequest", 400),
                ("TimedOut", 504),
            ]
            for cls_name, code in status_by_class:
                cls = getattr(tg_error, cls_name, None)
                if cls is not None and isinstance(exc, cls):
                    status = code
                    break

    status_text = "HTTP %d" % status if status is not None else "no HTTP status"
    return "%s %s: %s" % (status_text, name, reason)


def _is_parse_entities_error(exc):
    """True when Telegram rejected the message for bad parse_mode markup.

    A ``BadRequest: Can't parse entities`` is deterministic: it depends only on
    the message text + parse_mode, so retrying the identical call always fails
    the same way and needlessly degrades to the Google Chat fallback. Detecting
    it lets the retry drop parse_mode and still land the message in Telegram.
    """
    try:
        from telegram import error as tg_error

        bad_request = getattr(tg_error, "BadRequest", None)
        if bad_request is not None and not isinstance(exc, bad_request):
            return False
    except Exception:
        pass
    return "can't parse entities" in str(exc).lower()


# --- AC-2227 central bot router + send throttle ----------------------------
#
# Five bots by message CLASS; each destination Topic maps to exactly one class,
# so a service no longer needs its own bot token — the sender picks the bot from
# the destination topic (or an explicit ``bot_class``). Legacy callers still pass
# their own ``bot``; it is used only when no central token is configured.
_BOT_TOKEN_ENV = {
    "command":  "GAIUS_TGBOT_TOKEN",                  # @GaiusTgBot — interactive commands (3794)
    "report":   "GAIUS_REPORT_BOT_TOKEN",             # @GaiusReportBot — business + reports
    "service":  "GAIUS_INTERNAL_SERVICE_BOT_TOKEN",   # @GaiusInternalServiceBot — errors/ops
    "alert":    "GAIUS_ALERT_BOT_TOKEN",              # @GaiusAlertBot — all alerts (incl. ES/EA2)
    "ci":       "GAIUS_JENKINS_BOT_TOKEN",            # @GaiusJenkinsBot — CI/build/deploy
    "crowdsec": "GAIUS_CROWDSEC_BOT_TOKEN",           # @GaiusCrowdsecBot — IP-block / ban notices (3789)
}

# thread_id -> message class (a topic maps to exactly one bot = sender identity).
_TOPIC_CLASS = {
    3794: "command",
    3784: "report", 3788: "report", 3790: "report",
    3782: "service", 3785: "service", 3792: "service", 3793: "service",
    3783: "alert", 3786: "alert", 3787: "alert", 3791: "alert", 192: "alert",
    418195: "alert",
    3789: "crowdsec",
}

_bot_cache = {}
_bot_cache_lock = threading.Lock()

# Serialise sends per bot. The cached central Bot is shared across worker
# threads (e.g. celery --pool=threads), and on PTB v20+ every send runs inside
# ``async with bot:`` whose exit calls ``shutdown()``. Two overlapping sends on
# the same Bot let one thread tear down the HTTPXRequest the other is mid-flight
# on — Telegram then fails with ``RuntimeError('This HTTPXRequest is not
# initialized!')`` (wrapped in NetworkError) and the message silently degrades
# to the Google Chat fallback. Locks are keyed by token so a per-call legacy
# Bot with the same token serialises against the cached one too.
_send_locks = {}
_send_locks_guard = threading.Lock()


def _send_lock_for(bot):
    key = getattr(bot, "token", None) or id(bot)
    with _send_locks_guard:
        lock = _send_locks.get(key)
        if lock is None:
            lock = threading.Lock()
            _send_locks[key] = lock
        return lock


def _class_for(chat_id=None, bot_class=None):
    if bot_class:
        return bot_class
    if chat_id is not None:
        try:
            return _TOPIC_CLASS.get(thread_id_of(chat_id))
        except Exception:
            return None
    return None


def bot_token_for(chat_id=None, bot_class=None):
    """The centrally-mapped bot token for a destination topic / class, or ``""``."""
    cls = _class_for(chat_id, bot_class)
    if not cls:
        return ""
    return os.environ.get(_BOT_TOKEN_ENV.get(cls, ""), "") or ""


def bot_for(chat_id=None, bot_class=None):
    """A cached ``telegram.Bot`` for the central token of this topic/class (or None)."""
    token = bot_token_for(chat_id, bot_class)
    if not token:
        return None
    with _bot_cache_lock:
        b = _bot_cache.get(token)
        if b is None:
            b = telegram.Bot(token)
            _bot_cache[token] = b
        return b


# Per-chat send throttle. Telegram allows ~1 msg/s sustained per chat (bursts to
# ~20); the cert auto-renew loop blows past that, 429s, and used to drop to the
# silent Google Chat fallback. A token bucket smooths bursts proactively, and the
# 429 ``retry_after`` honoured below is the cross-process/pod backstop. Env-tunable.
_THROTTLE_RATE = float(os.environ.get("NOTIFICATION_MSGS_PER_SEC", "1") or 1)
_THROTTLE_BURST = int(os.environ.get("NOTIFICATION_BURST", "20") or 20)
_THROTTLE_MAX_RETRIES = int(os.environ.get("NOTIFICATION_MAX_RETRIES", "4") or 4)
_THROTTLE_MAX_BACKOFF = float(os.environ.get("NOTIFICATION_MAX_BACKOFF", "60") or 60)

_buckets = {}
_buckets_lock = threading.Lock()


def _base_chat(chat_id):
    try:
        return chat_id_of(chat_id)
    except Exception:
        return chat_id


def _throttle(chat_id):
    """Block until a send token is available for this chat (token bucket)."""
    if chat_id is None or _THROTTLE_RATE <= 0:
        return
    key = _base_chat(chat_id)
    now = time.monotonic()
    with _buckets_lock:
        tokens, ts = _buckets.get(key, (float(_THROTTLE_BURST), now))
        tokens = min(float(_THROTTLE_BURST), tokens + (now - ts) * _THROTTLE_RATE)
        if tokens >= 1:
            _buckets[key] = (tokens - 1, now)
            return
        wait = (1 - tokens) / _THROTTLE_RATE
        _buckets[key] = (0.0, now + wait)
    time.sleep(min(wait, _THROTTLE_MAX_BACKOFF))


def _retry_after(exc):
    """Seconds to wait if ``exc`` is a Telegram 429 RetryAfter, else None."""
    ra = getattr(exc, "retry_after", None)
    if isinstance(ra, (int, float)):
        return float(ra)
    try:
        from telegram import error as tg_error

        cls = getattr(tg_error, "RetryAfter", None)
        if cls is not None and isinstance(exc, cls):
            return float(getattr(exc, "retry_after", 1) or 1)
    except Exception:
        pass
    return None


def _is_transient_network_error(exc):
    """True for a PTB transport failure worth a short backoff + retry.

    ``NetworkError`` covers connection resets, timeouts and the httpx pool
    being torn down under us — all transient. ``BadRequest`` subclasses
    ``NetworkError`` in PTB but is deterministic (same call always fails), so
    it is excluded; retrying it would only delay the Google Chat fallback.
    """
    try:
        from telegram import error as tg_error
    except Exception:
        return False
    net = getattr(tg_error, "NetworkError", None)
    bad = getattr(tg_error, "BadRequest", None)
    if net is None or not isinstance(exc, net):
        return False
    return bad is None or not isinstance(exc, bad)


def send_telegram_notification(
    bot=None, chat_id=None, message=None, parse_mode=None,
    disable_web_page_preview=False, timeout=None, bot_class=None, alert=None,
):
    """Send a notification and record it. See :func:`_deliver` for delivery.

    ``alert`` optionally describes it for the console: a dict with any of
    ``source``, ``kind`` and ``severity``, or one made by ``alert_fields``.
    New call sites use ``alerts.send_alert`` instead.
    """
    delivered = _deliver(
        bot, chat_id, message, parse_mode, disable_web_page_preview, timeout, bot_class
    )
    record_alert(message, topic=chat_id, delivered=delivered, **(alert or {}))
    return delivered


def _deliver(
    bot=None, chat_id=None, message=None, parse_mode=None,
    disable_web_page_preview=False, timeout=None, bot_class=None,
):
    """Send a notification to Telegram, falling back to Google Chat.

    AC-2227: the bot is chosen centrally from the destination ``chat_id`` topic
    (or an explicit ``bot_class``); the legacy per-service ``bot`` is used only
    when no central token is configured. Sends are rate-limited per chat and
    honour Telegram's 429 ``retry_after`` (sleep+retry) before degrading to the
    Google Chat fallback, so a renewal burst no longer silently drops to gchat.

    ``chat_id`` is normally a :class:`Topic` constant, e.g. ``Topic.PAYMENTS``.
    """
    central = bot_for(chat_id, bot_class)
    if central is not None:
        bot = central
    if bot is None:
        # No central token configured and no legacy bot passed — can't reach
        # Telegram; degrade to Google Chat rather than raising.
        _gchat_fallback(message or "")
        return False

    try:
        parts = split_message(message, parse_mode) if isinstance(message, str) else [message]
    except Exception:  # noqa: BLE001 - a long message is still worth sending
        parts = [message]
    for index, part in enumerate(parts):
        error = _send_part(
            bot, chat_id, part, parse_mode, disable_web_page_preview, timeout
        )
        if error is None:
            continue
        where = (
            traceback.extract_tb(error.__traceback__)[-1]
            if error.__traceback__ is not None
            else "n/a"
        )
        unsent = message if index == 0 else "\n".join(parts[index:])
        _gchat_fallback(
            f"{unsent}\n\n*Error:*\n{_telegram_error_details(error)}\n\n*File Path:*\n{where}"
        )
        return False
    return True


def _send_part(bot, chat_id, message, parse_mode, disable_web_page_preview, timeout):
    """One Telegram message, retried as needed. None, or the error that stopped it."""
    _throttle(chat_id)

    send_lock = _send_lock_for(bot)
    pm = parse_mode
    last_exc = RuntimeError("no send attempt was made")
    for attempt in range(_THROTTLE_MAX_RETRIES):
        try:
            with send_lock:
                _send_once(bot, chat_id, message, pm, disable_web_page_preview, timeout)
            return None
        except Exception as exc:
            last_exc = exc
            # 429: Telegram tells us exactly how long to wait — honour it instead
            # of burning the retry and dropping to gchat.
            ra = _retry_after(exc)
            if ra is not None and attempt < _THROTTLE_MAX_RETRIES - 1:
                time.sleep(min(ra + 0.5, _THROTTLE_MAX_BACKOFF))
                continue
            # A parse-entities error is deterministic — drop parse_mode and retry
            # once as plain text, without the markup.
            if pm is not None and _is_parse_entities_error(exc) and attempt < _THROTTLE_MAX_RETRIES - 1:
                message = plain_text(message, pm)
                pm = None
                continue
            # Transient transport failures (connection reset, timeout, httpx
            # pool shutdown race) deserve a short backoff + retry before the
            # message is written off to the Google Chat fallback.
            if _is_transient_network_error(exc) and attempt < _THROTTLE_MAX_RETRIES - 1:
                time.sleep(min(1.0 + attempt, _THROTTLE_MAX_BACKOFF))
                continue
            break

    return last_exc


# --- Logging handler: routes errors to the right notification topic ---------


class _RequestMetaFormatter(logging.Formatter):
    """Appends request user/IP/referer when a log record carries a request."""

    meta_attrs = ["REMOTE_ADDR", "HOSTNAME", "HTTP_REFERER"]

    def format(self, record):
        s = super().format(record)
        request = getattr(record, "request", None)
        if request is not None:
            try:
                s += f"\nUSER: {getattr(request, 'user', '')}"
                meta = getattr(request, "META", {}) or {}
                for attr in self.meta_attrs:
                    if attr in meta:
                        s += f"\n{attr}: {meta[attr]}"
            except Exception:
                pass
        return s


class TelegramLogHandler(logging.Handler):
    """Django logging handler that posts log records to a Telegram topic.

    Replaces the old per-service log handlers (the retired Discord one and the
    v13-only ``django_log_to_telegram.log.AdminTelegramHandler``). Configure one handler
    per level/topic, e.g. CRITICAL -> Topic.CRITICAL_ERRORS and
    ERROR -> Topic.APP_ERRORS, both pointed at the service's own bot token.

    Sends as plain text (no parse_mode) so raw tracebacks can't trip Telegram's
    HTML/Markdown parser. Failures degrade to the Google Chat fallback and never
    propagate back into logging, so there is no recursion risk.

    **Throttling/dedup:** repeats of the same error signature (logger + level +
    call site + message template) are suppressed within ``throttle_seconds``
    (default 60) so a hot error path can't flood the topic. The first send after
    a window appends a ``(+N similar suppressed …)`` note with the count dropped
    during the window. State is per-process and shared across handler instances.
    """

    # Process-wide throttle state (shared by all handler instances so the
    # network send happens outside the lock).
    _throttle_lock = threading.Lock()
    _last_sent = {}  # signature -> monotonic ts of last send
    _suppressed = {}  # signature -> count suppressed since last send

    def __init__(self, *args, **kwargs):
        super().__init__()
        self.bot_token = kwargs.get("bot_token") or kwargs.get("bot_id")
        self.chat_id = kwargs.get("chat_id")
        self.service = kwargs.get("service", "")
        self.throttle_seconds = int(kwargs.get("throttle_seconds", 60))
        self.setFormatter(_RequestMetaFormatter())

    def _signature(self, record):
        # Group by call site + level + raw message template (not the formatted
        # message, which may carry per-event values), so identical errors collapse.
        return f"{record.name}:{record.levelno}:{record.pathname}:{record.lineno}:{str(record.msg)[:200]}"

    def emit(self, record):
        try:
            sig = self._signature(record)
            now = time.monotonic()
            with self._throttle_lock:
                last = self._last_sent.get(sig)
                if last is not None and (now - last) < self.throttle_seconds:
                    # Within the cooldown for this signature — count and drop.
                    self._suppressed[sig] = self._suppressed.get(sig, 0) + 1
                    return
                suppressed = self._suppressed.pop(sig, 0)
                self._last_sent[sig] = now

            # AC-2227: the bot is resolved centrally from self.chat_id's topic
            # (CRITICAL/APP errors -> @GaiusInternalServiceBot). self.bot_token is
            # only a dev fallback when no central token is configured — this is what
            # fixes services whose own bot was never added to the group.
            legacy = telegram.Bot(self.bot_token) if self.bot_token else None
            prefix = f"[{self.service}] " if self.service else ""
            text = prefix + self.format(record)
            if suppressed:
                text += (
                    f"\n\n(+{suppressed} similar suppressed in the last "
                    f"{self.throttle_seconds}s)"
                )
            name = (
                AlertName.APP_CRITICAL
                if record.levelno >= logging.CRITICAL
                else AlertName.APP_ERROR
            )
            send_telegram_notification(
                legacy,
                self.chat_id,
                text,
                parse_mode=None,
                alert=alert_fields(name),
            )
        except Exception:
            # A logging handler must never raise.
            self.handleError(record)
