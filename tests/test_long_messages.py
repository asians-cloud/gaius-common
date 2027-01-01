import html
from unittest import mock

import pytest
from telegram import error as tg_error

from gaius_common.utils import alerts, telegram


class Bot:
    """python-telegram-bot v13 (sync) or v20+ (async), refusing what it is told to."""

    def __init__(self, asynchronous, refuse=()):
        self.asynchronous, self.refuse, self.sent = asynchronous, refuse, []
        self.token = f"tok{id(self)}"

    def _take(self, kwargs):
        mode = kwargs.get("parse_mode")
        if mode and any(bad in kwargs["text"] for bad in self.refuse):
            raise tg_error.BadRequest("Can't parse entities: unsupported start tag")
        self.sent.append((kwargs["text"], mode))

    def send_message(self, **kwargs):
        if not self.asynchronous:
            return self._take(kwargs)

        async def send():
            self._take(kwargs)

        return send()

    async def __aenter__(self):
        return self

    async def __aexit__(self, *args):
        return False


@pytest.fixture(params=[False, True], ids=["v13", "v20"])
def bot(request, monkeypatch):
    monkeypatch.setattr(telegram, "_ptb_is_async", lambda: request.param)
    monkeypatch.setattr(telegram, "_throttle", lambda chat: None)
    monkeypatch.setattr(telegram, "bot_for", lambda *args: None)
    monkeypatch.setattr(telegram, "record_alert", mock.Mock())
    return Bot(request.param)


def balanced(part):
    stack = []
    for tag in telegram._TAG.finditer(part):
        if not tag.group(1):
            stack.append(tag.group(2))
        elif not stack or stack.pop() != tag.group(2):
            return False
    return not stack


def test_a_long_plain_message_is_sent_in_parts_and_recorded_once(bot):
    message = "".join(f"line {i} of the report\n" for i in range(600))
    assert telegram.send_telegram_notification(bot, "-1_5", message) is True
    parts = [text for text, _ in bot.sent]
    assert len(parts) > 1 and "".join(parts) == message
    assert all(part.endswith("\n") and len(part) <= 4096 for part in parts)
    assert telegram.record_alert.call_count == 1
    assert telegram.record_alert.call_args.args == (message,)


def test_long_html_keeps_its_tags_and_entities_whole(bot):
    rows = "".join(f"<i>row {i}</i> a &lt;b&gt; &amp; c\n" for i in range(500))
    message = f'<b>Report</b>\n<pre><code class="language-py">{rows}</code></pre>'
    telegram.send_telegram_notification(bot, "-1_5", message, "HTML")
    parts = [text for text, _ in bot.sent]
    assert len(parts) > 2
    for part in parts:
        assert balanced(part) and len(part) <= 4096
        assert "&" not in telegram._ENTITY.sub("", part)
    assert all(part.startswith('<pre><code class="language-py">') for part in parts[1:])
    seen = "".join(telegram.plain_text(part, "HTML") for part in parts)
    assert seen == telegram.plain_text(message, "HTML")


def test_one_endless_line_is_still_split(bot):
    telegram.send_telegram_notification(bot, "-1_5", "<pre>" + "x" * 9000 + "</pre>", "HTML")
    assert len(bot.sent) == 3 and all(balanced(text) for text, _ in bot.sent)
    assert "".join(telegram.plain_text(text, "HTML") for text, _ in bot.sent) == "x" * 9000


def test_past_the_cap_both_ends_are_kept_and_the_cut_is_said(bot):
    message = "start\n" + "y\n" * 40000 + "end"
    telegram.send_telegram_notification(bot, "-1_5", message)
    parts = [text for text, _ in bot.sent]
    assert len(parts) == telegram._MAX_PARTS
    assert parts[0].startswith("start") and parts[-1].endswith("end")
    assert "the rest is in the console" in parts[-2]
    assert all(len(part) <= 4096 for part in parts)


def test_emoji_count_twice_as_telegram_counts_them():
    parts = telegram.split_message("\U0001f525" * 3000)
    assert all(telegram._length(part) <= 4096 for part in parts)
    assert "".join(parts) == "\U0001f525" * 3000


def test_content_is_plain_text_and_the_markup_is_made_here(bot):
    alerts.send_alert(
        "port.drift",
        "load < 5 & <pre> here",
        node=["n<1>"],
        metrics={"metric": "ports", "value": 2, "threshold": 0},
        bot=bot,
    )
    ((text, mode),) = bot.sent
    assert mode == "HTML" and text.startswith("<b>Ports were missing")
    assert "load &lt; 5 &amp; &lt;pre&gt; here" in text and "Node: n&lt;1&gt;" in text
    assert "ports 2 (threshold 0)" in text and balanced(text)
    assert telegram.record_alert.call_args.args == (text,)


def test_a_long_alert_is_one_record(bot):
    alerts.send_alert("port.drift", "a < b\n" * 2000, bot=bot, resolved=True)
    assert len(bot.sent) > 1 and telegram.record_alert.call_count == 1
    assert bot.sent[0][0].startswith("<b>Resolved: ")


def test_refused_html_arrives_as_readable_text(bot):
    bot.refuse = ("<oops",)
    message = '<b>Down</b> a &amp; b <a href="https://x.y/?a=1&amp;b=2">link</a> <oops> 1 < 2'
    assert telegram.send_telegram_notification(bot, "-1_5", message, "HTML") is True
    assert bot.sent == [("Down a & b link (https://x.y/?a=1&b=2) <oops> 1 < 2", None)]
    assert html.unescape("&amp;") == "&"


def test_refused_markdown_loses_its_escapes(bot):
    bot.refuse = ("*",)
    telegram.send_telegram_notification(bot, "-1_5", r"*Switch* a\.b\-c", "MarkdownV2")
    assert bot.sent == [("*Switch* a.b-c", None)]


def test_the_long_message_helper_splits_too(bot):
    telegram.send_long_message_as_reply(bot, "z\n" * 5000, "-1_5", "HTML")
    assert len(bot.sent) == 3 and telegram.record_alert.call_count == 1
