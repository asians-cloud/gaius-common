import json
import logging
from datetime import datetime
from unittest import mock

import pytest

from gaius_common.utils import alerts, telegram
from gaius_common.utils.alert_names import SPECS, AlertName


def test_every_name_has_a_complete_spec():
    assert set(SPECS) == set(AlertName)
    for name, spec in SPECS.items():
        assert spec.title and spec.hint and "\n" not in spec.hint, name
        assert spec.level in ("action", "watch", "info"), name
        assert telegram.topic_of(name)
    assert SPECS["crowdsec.ban"].level == "info"
    assert SPECS[AlertName.NK_TRAFFIC_EMERGENCY].level == "action"
    assert telegram.topic_of(AlertName.NK_TRAFFIC_WARNING).endswith("_192")


def test_an_alert_needs_only_a_name_and_content():
    with mock.patch.object(
        telegram, "_deliver", return_value=True
    ) as deliver, mock.patch.object(telegram, "record_alert") as record:
        assert alerts.send_alert(AlertName.PORT_DRIFT, "drift") is True
    assert deliver.call_args.args[1] == telegram.Topic.USER
    fields = record.call_args.kwargs
    assert fields["name"] == "port.drift" and fields["title"]
    assert not {
        "cname",
        "domain",
        "cluster",
        "node",
        "metrics",
        "resolved",
        "details",
    } & set(fields)


def test_one_value_or_several_become_a_sorted_list():
    fields = alerts.alert_fields(
        "port.drift",
        cname="b.fr5.net",
        node=["n2", "n1", "n2", "", None],
        cluster=(),
        metrics={"value": 9},
        details={"when": datetime(2027, 1, 1)},
        resolved=True,
    )
    assert fields["cname"] == ["b.fr5.net"] and fields["node"] == ["n1", "n2"]
    assert "cluster" not in fields and fields["metrics"] == [{"value": 9}]
    assert fields["resolved"] is True
    json.dumps(fields)


def test_the_caller_can_choose_the_topic():
    with mock.patch.object(
        telegram, "_deliver", return_value=False
    ) as deliver, mock.patch.object(telegram, "record_alert") as record:
        assert alerts.send_alert("cluster.down", "x", chat_id="-1_9") is False
    assert deliver.call_args.args[1] == "-1_9"
    assert record.call_args.kwargs["delivered"] is False


@pytest.mark.parametrize("details", [object(), {1: {2, 3}}])
def test_odd_details_do_not_reach_the_caller(details):
    assert alerts.alert_fields("port.drift", details=details)["name"] == "port.drift"


def test_a_value_that_cannot_be_read_keeps_the_name():
    class Broken:
        def __iter__(self):
            raise RuntimeError

    assert alerts.alert_fields(AlertName.PORT_DRIFT, node=Broken()) == {
        "name": "port.drift"
    }


def test_an_unknown_name_still_sends():
    assert telegram.topic_of("new.thing") == telegram.Topic.APP_ERRORS
    assert alerts.alert_fields("new.thing") == {"name": "new.thing"}


def test_logged_errors_are_named():
    handler = telegram.TelegramLogHandler(chat_id="-1_3785", throttle_seconds=0)
    with mock.patch.object(telegram, "send_telegram_notification") as send:
        for level, name in (
            (logging.ERROR, "app.error"),
            (logging.CRITICAL, "app.critical"),
        ):
            handler.emit(
                logging.makeLogRecord({"levelno": level, "msg": name, "name": name})
            )
            assert send.call_args.kwargs["alert"]["name"] == name
