"""A record of every alert, so the console can list and count them.

Sending a Telegram notification records it automatically. The domain service
stores it (task ``domain.record_alert``). Recording never delays or breaks the
alert itself: it is queued from its own thread, and any failure is logged and
dropped.
"""

import logging
import os
import re
import socket
import threading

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


def record_alert(message, topic="", delivered=True, **fields):
    """Optional ``fields``: source, kind, severity, cname, domain."""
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
