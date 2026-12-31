from unittest import mock

from gaius_common.utils import alerts, telegram


def test_a_notification_is_recorded_with_what_it_is_about():
    with mock.patch.object(telegram, "_deliver", return_value=True), mock.patch(
        "celery.current_app"
    ) as app:
        app.conf.broker_url = "redis://x"
        telegram.send_telegram_notification(None, "-1_5", "down", alert={"kind": "port", "cname": "a.fr5.net"})
    kwargs = app.send_task.call_args.kwargs["kwargs"]
    assert app.send_task.call_args.args == ("domain.record_alert",)
    assert (kwargs["kind"], kwargs["cname"], kwargs["topic"], kwargs["delivered"]) == ("port", "a.fr5.net", "-1_5", True)


def test_a_broker_failure_does_not_stop_the_alert():
    with mock.patch.object(telegram, "_deliver", return_value=True), mock.patch("celery.current_app") as app:
        app.send_task.side_effect = OSError
        assert telegram.send_telegram_notification(None, "-1_5", "down") is True


def test_pod_suffixes_are_not_part_of_the_source(monkeypatch):
    monkeypatch.delenv("ALERT_SOURCE", raising=False)
    monkeypatch.setattr(alerts.socket, "gethostname", lambda: "plan-prod-celery-7d9f8b6c5-x2kqp")
    assert alerts.source_name() == "plan-prod-celery"
