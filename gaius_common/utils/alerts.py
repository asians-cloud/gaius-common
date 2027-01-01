"""A record of every alert, so the console can list and count them.

Sending a Telegram notification records it automatically. The domain service
stores it (task ``domain.record_alert``). Recording never delays or breaks the
alert itself: it is queued from its own thread, and any failure is logged and
dropped.

New call sites use :func:`send_alert` with a name from :mod:`.alert_names`.
"""

import json
import logging
import os
import re
import socket
import threading

from gaius_common.utils.alert_names import SPECS, AlertName

__all__ = [
    "AlertName",
    "SPECS",
    "alert_fields",
    "record_alert",
    "send_alert",
    "source_name",
]

logger = logging.getLogger("gaius.alerts")

RECORD_TASK = "domain.record_alert"
# Its own queue and worker, apart from the domain service's other work.
RECORD_QUEUE = "alerts-domain"
MAX_LENGTH = 4000
# Publishes in flight at once. Past this the broker is stuck, and records are dropped.
_in_flight = threading.BoundedSemaphore(50)


def source_name():
    """ALERT_SOURCE, else the pod name without its replica suffixes."""
    name = os.environ.get("ALERT_SOURCE")
    if name:
        return name
    return re.sub(r"(-[a-z0-9]{8,10})?-[a-z0-9]{5}$", "", socket.gethostname())


def _publish(app, kwargs):
    try:
        app.send_task(
            RECORD_TASK,
            kwargs=kwargs,
            queue=RECORD_QUEUE,
            retry=False,
            ignore_result=True,
        )
    except Exception as error:  # noqa: BLE001
        logger.warning("alert not recorded: %s", type(error).__name__)
    finally:
        _in_flight.release()


def _listed(value):
    """One value or several, as a sorted list without repeats or blanks."""
    if value is None:
        return []
    if isinstance(value, (str, bytes)) or not hasattr(value, "__iter__"):
        value = [value]
    return sorted({str(item) for item in value if item not in (None, "")})


def _plain(value):
    """``value`` as it will survive the broker's JSON."""
    try:
        return json.loads(json.dumps(value, default=str))
    except (TypeError, ValueError, RecursionError):
        return {"text": str(value)[:MAX_LENGTH]}


def alert_fields(
    name,
    *,
    cname=None,
    domain=None,
    cluster=None,
    node=None,
    metrics=None,
    resolved=False,
    details=None,
):
    """What to record about one alert, for ``record_alert(**fields)``.

    For services that send to Telegram their own way. Everything but ``name`` is
    optional. ``cname``, ``domain``, ``cluster`` and ``node`` take one value or a
    list. ``metrics`` takes a dict or a list of dicts, each with any of
    ``metric``, ``value``, ``threshold`` and ``unit``. Never raises.
    """
    try:
        fields = {"name": str(getattr(name, "value", name))}
        spec = SPECS.get(name)
        if spec:
            fields.update(
                title=spec.title,
                level=spec.level,
                hint=spec.hint,
                lasting=spec.lasting,
            )
        subjects = dict(cname=cname, domain=domain, cluster=cluster, node=node)
        for key, value in subjects.items():
            found = _listed(value)
            if found:
                fields[key] = found
        if metrics:
            fields["metrics"] = _plain(
                [metrics] if isinstance(metrics, dict) else list(metrics)
            )
        if resolved:
            fields["resolved"] = True
        if details:
            fields["details"] = _plain(details)
        return fields
    except Exception as error:  # noqa: BLE001 - alerting must carry on
        logger.warning("alert details dropped: %s", type(error).__name__)
        return {"name": str(getattr(name, "value", name))}


def send_alert(
    name,
    content,
    *,
    cname=None,
    domain=None,
    cluster=None,
    node=None,
    metrics=None,
    resolved=False,
    details=None,
    bot=None,
    chat_id=None,
    parse_mode=None,
    disable_web_page_preview=False,
    timeout=None,
    long=False,
):
    """Send ``content`` to Telegram and record it under ``name``.

    It goes to the name's topic unless ``chat_id`` says otherwise. ``long`` sends
    a long text as a message and replies to it. The other arguments are those of
    :func:`alert_fields` and ``send_telegram_notification``.
    """
    # Imported here: telegram imports this module.
    from gaius_common.utils import telegram

    fields = alert_fields(
        name,
        cname=cname,
        domain=domain,
        cluster=cluster,
        node=node,
        metrics=metrics,
        resolved=resolved,
        details=details,
    )
    if chat_id is None:
        chat_id = telegram.topic_of(name)
    if long:
        telegram.send_long_message_as_reply(
            bot or telegram.bot_for(chat_id),
            content,
            chat_id,
            parse_mode,
            alert=fields,
        )
        return True
    return telegram.send_telegram_notification(
        bot,
        chat_id,
        content,
        parse_mode,
        disable_web_page_preview,
        timeout,
        alert=fields,
    )


def record_alert(message, topic="", delivered=True, **fields):
    """Optional ``fields``: source, kind, severity, and those of :func:`alert_fields`."""
    if os.environ.get("ALERT_RECORD", "1") == "0":
        return
    try:
        from celery import current_app

        # An unconfigured app would sit trying to reach a default broker.
        if not current_app.conf.broker_url:
            return
        kwargs = {
            "source": source_name(),
            **fields,
            "topic": str(topic or ""),
            "message": str(message or "")[:MAX_LENGTH],
            "delivered": bool(delivered),
        }
        # The app is resolved here: another thread may not see the current one.
        # Not a daemon, so a short script still sends it before exiting.
        if not _in_flight.acquire(blocking=False):
            logger.warning("alert not recorded: broker is not keeping up")
            return
        thread = threading.Thread(
            target=_publish, args=(current_app._get_current_object(), kwargs)
        )
        thread.start()
        return thread
    except Exception as error:  # noqa: BLE001 - alerting must carry on
        logger.warning("alert not recorded: %s", type(error).__name__)
