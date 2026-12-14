"""Tests for consume() pausing while a message's follow-up runs (pika is faked).

Run from backend_fastapi/:  python -m pytest -q tests/test_rabbitmq_consume.py
"""
import threading

import pytest

from utils.utils_communication import rabbitmq


class FakeChannel:
    """Delivers the given messages one by one, like prefetch=1: the next only after an ack."""

    def __init__(self, log, bodies):
        self.log, self.bodies, self.callback, self.consuming = log, list(bodies), None, False
        self.connection = None

    def queue_declare(self, **kw):
        pass

    def basic_qos(self, **kw):
        pass

    def basic_consume(self, queue, on_message_callback, auto_ack):
        self.callback, self.consuming = on_message_callback, True
        return "ctag-1"

    def basic_cancel(self, tag):
        self.log.append(("cancel", tag))
        self.consuming = False

    def basic_ack(self, tag):
        self.log.append(("ack", tag))
        self.unacked = False

    def basic_nack(self, tag, requeue):
        self.log.append(("nack", tag))
        self.unacked = False

    def start_consuming(self):
        tag = 0
        self.unacked = False
        while self.consuming:
            self.connection.run_callbacks()
            if self.unacked or not self.consuming:
                continue
            if not self.bodies:
                self.consuming = False      # nothing left: stop as if cancelled
                break
            tag += 1
            self.unacked = True
            method = type("M", (), {"delivery_tag": tag})()
            self.callback(self, method, None, self.bodies.pop(0))
        self.connection.run_callbacks()


class FakeConnection:
    def __init__(self, channel):
        self._channel, self.callbacks, self.lock = channel, [], threading.Lock()
        channel.connection = self

    def channel(self):
        return self._channel

    def add_callback_threadsafe(self, fn):
        with self.lock:
            self.callbacks.append(fn)

    def run_callbacks(self):
        with self.lock:
            callbacks, self.callbacks = self.callbacks, []
        for fn in callbacks:
            fn()

    def close(self):
        self._channel.log.append(("close",))


@pytest.fixture
def fake(monkeypatch):
    log = []

    def make(bodies):
        channel = FakeChannel(log, bodies)
        monkeypatch.setattr(rabbitmq, "_get_connection_parameters", lambda: None)
        monkeypatch.setattr(rabbitmq.pika, "BlockingConnection", lambda params: FakeConnection(channel))
        return channel
    make.log = log
    return make


def test_without_follow_up_every_message_is_acked_and_consuming_goes_on(fake):
    fake([b"a", b"b"])
    seen = []
    assert rabbitmq.consume("q", lambda body, *a: seen.append(body), prefetch=1) is False
    assert seen == [b"a", b"b"]
    assert [e for e in fake.log if e[0] == "ack"] == [("ack", 1), ("ack", 2)]


def test_a_follow_up_pauses_consuming_until_it_has_finished(fake):
    fake([b"a", b"b"])
    events = []

    def on_message(body, *a):
        events.append(("message", body))
        return lambda: events.append(("followup", body, [e[0] for e in fake.log]))

    assert rabbitmq.consume("q", on_message, prefetch=1) is True
    # only the first message was taken; it was acked after the consumer was cancelled,
    # and consume() returned only after its follow-up ran
    assert events[0] == ("message", b"a") and events[1][:2] == ("followup", b"a")
    assert ("message", b"b") not in events
    assert fake.log[:2] == [("cancel", "ctag-1"), ("ack", 1)]
    assert ("close",) in fake.log


def test_a_failing_handler_nacks_and_a_failing_follow_up_is_contained(fake):
    fake([b"a"])

    def boom(*a):
        raise RuntimeError("x")
    assert rabbitmq.consume("q", boom, prefetch=1) is False
    assert ("nack", 1) in fake.log

    fake.log.clear()
    fake([b"b"])
    assert rabbitmq.consume("q", lambda *a: boom, prefetch=1) is True
    assert ("ack", 1) in fake.log
