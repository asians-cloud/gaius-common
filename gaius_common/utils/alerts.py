"""A record of every alert, so the console can list and count them.

Sending a Telegram notification records it automatically. The domain service
stores it (task ``domain.record_alert``). Recording never delays or breaks the
alert itself: any failure here is logged and dropped.
"""

import logging
import os
import re
import socket

logger = logging.getLogger("gaius.alerts")

RECORD_TASK = "domain.record_alert"
RECORD_QUEUE = "domain"
MAX_LENGTH = 4000


def source_name():
    """ALERT_SOURCE, else the pod name without its replica suffixes."""
    name = os.environ.get("ALERT_SOURCE")
    if name:
        return name
    return re.sub(r"(-[a-z0-9]{8,10})?-[a-z0-9]{5}$", "", socket.gethostname())


def record_alert(message, topic="", delivered=True, **fields):
    """Optional ``fields``: source, kind, severity, cname, domain."""
    if os.environ.get("ALERT_RECORD", "1") == "0":
        return
    try:
        from celery import current_app

        # An unconfigured app would sit trying to reach a default broker.
        if not current_app.conf.broker_url:
            return
        current_app.send_task(
            RECORD_TASK,
            kwargs={
                "source": source_name(),
                **fields,
                "topic": str(topic or ""),
                "message": str(message or "")[:MAX_LENGTH],
                "delivered": bool(delivered),
            },
            queue=RECORD_QUEUE,
            retry=False,
            ignore_result=True,
        )
    except Exception as error:  # noqa: BLE001 - alerting must carry on
        logger.warning("alert not recorded: %s", type(error).__name__)
