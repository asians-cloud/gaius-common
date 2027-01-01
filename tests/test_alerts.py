import threading
from unittest import mock

from gaius_common.utils import alerts, telegram


def recording():
    """A stand-in celery app that notes which thread published."""
    current = mock.patch("celery.current_app")
    app = current.start()
    real = app._get_current_object.return_value
    app.conf.broker_url = "redis://x"
    return current, real


def finish():
    for thread in threading.enumerate():
        if thread is not threading.current_thread() and not thread.daemon:
            thread.join(5)


def test_a_notification_is_recorded_with_what_it_is_about():
    current, app = recording()
    with mock.patch.object(telegram, "_deliver", return_value=True):
        telegram.send_telegram_notification(None, "-1_5", "down", alert={"kind": "port", "cname": "a.fr5.net"})
    finish()
    current.stop()
    kwargs = app.send_task.call_args.kwargs["kwargs"]
    assert app.send_task.call_args.args == ("domain.record_alert",)
    assert (kwargs["kind"], kwargs["cname"], kwargs["topic"], kwargs["delivered"]) == ("port", "a.fr5.net", "-1_5", True)


def test_a_slow_broker_does_not_hold_the_caller():
    current, app = recording()
    release = threading.Event()
    app.send_task.side_effect = lambda *args, **kwargs: release.wait(5)
    thread = alerts.record_alert("down")
    still_publishing = thread.is_alive()
    release.set()
    finish()
    current.stop()
    assert still_publishing


def test_a_broker_failure_does_not_stop_the_alert():
    current, app = recording()
    app.send_task.side_effect = OSError
    with mock.patch.object(telegram, "_deliver", return_value=True):
        assert telegram.send_telegram_notification(None, "-1_5", "down") is True
    finish()
    current.stop()


def test_pod_suffixes_are_not_part_of_the_source(monkeypatch):
    monkeypatch.delenv("ALERT_SOURCE", raising=False)
    monkeypatch.setattr(alerts.socket, "gethostname", lambda: "plan-prod-celery-7d9f8b6c5-x2kqp")
    assert alerts.source_name() == "plan-prod-celery"
