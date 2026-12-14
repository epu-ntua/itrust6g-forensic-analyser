"""Tests for the RabbitMQ case consumers (doa, aite): skipping the messages waiting
at start, and what each channel passes on to the case.

The broker, case creation, acquisition and the pipeline are mocked.
Run from backend_fastapi/:  python -m pytest -q tests/test_case_consumer.py
"""
import json
import threading
from dataclasses import replace

import pytest

from utils.utils_communication import rabbitmq_communication as rc
from utils.utils_general import case_management as cm

STIX = {"type": "bundle", "id": "bundle--1", "x_run_id": "run-1",
        "objects": [{"type": "indicator", "id": "indicator--1", "pattern": "[x:y = 1]"}]}


@pytest.fixture
def mocks(tmp_path, monkeypatch):
    """Record create_case / acquire_case_data / run_case_pipeline calls."""
    calls = {"create": [], "acquire": [], "pipeline": []}
    counter = iter(range(1, 1000))

    def create_case(origin, source, trigger):
        ts = f"2026_{next(counter)}"
        calls["create"].append((origin, source, trigger))
        return {"case_name": f"Case_{origin}_{ts}", "case_timestamp": ts}

    monkeypatch.setattr(rc, "create_case", create_case)
    monkeypatch.setattr(rc, "acquire_case_data",
                        lambda *a, **kw: calls["acquire"].append((a, kw)))
    def run_case_pipeline(origin, ts, attacks):
        calls["pipeline"].append((origin, ts))
        return {"failed_stages": calls.get("failed_stages", [])}

    monkeypatch.setattr(rc, "run_case_pipeline", run_case_pipeline)
    calls["tmp"] = tmp_path
    return calls


def channel(name, tmp_path):
    """A fresh copy of a channel (own counters), writing its last message to tmp_path."""
    base = rc.CHANNELS[name]
    return replace(base, state=rc._new_state(), skip_remaining=None, thread=None,
                   lock=threading.Lock(), last_message_file=str(tmp_path / f"{name}.json"))


def deliver(ch, body, message_id=None, run=True):
    """Hand a message to the handler; ``run``: also run the pipeline follow-up it returns
    (what consume() does after pausing and acking)."""
    props = type("Props", (), {"message_id": message_id})()
    followup = rc.handle_case_message(ch, body, None, props, None, None)
    if run and followup:
        followup()
    return followup


def waiting(monkeypatch, count):
    monkeypatch.setattr(rc, "get_queue_status",
                        lambda q: {"queue": q, "message_count": count, "consumer_count": 0})


# --- messages waiting at start ---------------------------------------------------

@pytest.mark.parametrize("name", ["doa", "aite"])
def test_all_waiting_but_the_newest_are_skipped(mocks, monkeypatch, name):
    ch = channel(name, mocks["tmp"])
    waiting(monkeypatch, 5)
    rc._count_waiting(ch)
    for i in range(5):
        deliver(ch, json.dumps({**STIX, "x_run_id": f"run-{i}", "run_id": f"run-{i}"}).encode())
    # 4 oldest acked without a case, the newest created one
    assert ch.state["waiting_at_start"] == 5 and ch.state["waiting_skipped"] == 4
    assert [c[2]["run_id"] for c in mocks["create"]] == ["run-4"]
    # every later message is processed normally
    deliver(ch, json.dumps({**STIX, "x_run_id": "run-5", "run_id": "run-5"}).encode())
    assert [c[2]["run_id"] for c in mocks["create"]] == ["run-4", "run-5"]
    assert len(mocks["pipeline"]) == 2


def test_one_waiting_message_is_processed(mocks, monkeypatch):
    ch = channel("doa", mocks["tmp"])
    waiting(monkeypatch, 1)
    rc._count_waiting(ch)
    deliver(ch, json.dumps(STIX).encode())
    assert ch.state["waiting_skipped"] == 0 and len(mocks["create"]) == 1


def test_waiting_is_counted_only_at_the_first_connect(mocks, monkeypatch):
    ch = channel("aite", mocks["tmp"])
    waiting(monkeypatch, 0)
    rc._count_waiting(ch)
    waiting(monkeypatch, 3)   # a reconnect later: messages waiting are new ones
    rc._count_waiting(ch)
    for i in range(3):
        deliver(ch, json.dumps({"run_id": f"r{i}"}).encode())
    assert len(mocks["create"]) == 3


def test_queue_not_inspectable_then_nothing_is_skipped(mocks, monkeypatch):
    ch = channel("doa", mocks["tmp"])
    monkeypatch.setattr(rc, "get_queue_status", lambda q: None)
    rc._count_waiting(ch)
    deliver(ch, json.dumps(STIX).encode())
    assert len(mocks["create"]) == 1
    waiting(monkeypatch, 4)   # counted later: a message was already processed
    rc._count_waiting(ch)
    assert ch.skip_remaining == 0


# --- what each channel passes on ---------------------------------------------------

def test_doa_passes_the_stix_objects(mocks):
    ch = channel("doa", mocks["tmp"])
    ch.skip_remaining = 0
    deliver(ch, json.dumps(STIX).encode())
    origin, source, trigger = mocks["create"][0]
    assert (origin, source) == ("doa", "use-case-1-v1")
    assert trigger["queue"] == ch.queue and trigger["run_id"] == "run-1"
    assert trigger["bundle_id"] == "bundle--1"  # the sender's bundle, kept for traceability
    args, kwargs = mocks["acquire"][0]
    assert kwargs["message_objects"] == STIX["objects"] and "message_body" not in kwargs


def test_doa_records_every_x_run_id_and_never_makes_one_up(mocks):
    ch = channel("doa", mocks["tmp"])
    ch.skip_remaining = 0
    objects = [{"type": "report", "id": "report--1", "x_run_id": "run-a"},
               {"type": "observed-data", "id": "observed-data--1", "x_run_id": "run-b"},
               {"type": "indicator", "id": "indicator--1", "x_run_id": "run-a"}]
    deliver(ch, json.dumps({"type": "bundle", "id": "bundle--9", "objects": objects}).encode(),
            message_id="amqp-1")
    deliver(ch, json.dumps({"type": "bundle", "id": "bundle--10",
                            "objects": [{"type": "report", "id": "report--2"}]}).encode(), message_id="amqp-2")
    first, second = (c[2] for c in mocks["create"])
    assert first["x_run_ids"] == ["run-a", "run-b"] and first["message_id"] == "amqp-1"
    assert [s["object_id"] for s in first["x_run_id_source"]] == ["report--1", "observed-data--1", "indicator--1"]
    assert first["report_ids"] == ["report--1"] and first["run_id"] == "run-a"
    # no x_run_id: none recorded; the message id only names the files (run_id)
    assert second["x_run_ids"] == [] and second["run_id"] == "amqp-2"


def test_doa_bare_list_has_no_bundle_id(mocks):
    ch = channel("doa", mocks["tmp"])
    ch.skip_remaining = 0
    deliver(ch, json.dumps(STIX["objects"]).encode(), message_id="m-1")
    assert mocks["create"][0][2]["bundle_id"] is None


def test_aite_passes_the_raw_body(mocks):
    ch = channel("aite", mocks["tmp"])
    ch.skip_remaining = 0
    body = json.dumps({"run_id": "aite-7", "anything": [1, 2]}).encode()
    deliver(ch, body)
    origin, source, trigger = mocks["create"][0]
    assert (origin, source) == ("aite", "aite")
    assert trigger == {"type": "rabbitmq", "queue": "aite.forensics_analyser.response",
                       "run_id": "aite-7", "received_at": trigger["received_at"], "message_id": None,
                       "x_run_ids": [], "x_run_id_source": []}
    args, kwargs = mocks["acquire"][0]
    assert kwargs["message_body"] == body and "message_objects" not in kwargs
    assert kwargs["message_queue"] == "aite.forensics_analyser.response"
    assert mocks["pipeline"] == [("aite", "2026_1")]
    assert json.loads((mocks["tmp"] / "aite.json").read_text())["outcome"] == "case created, pipeline done"


def test_aite_run_id_falls_back_to_message_id_then_hash(mocks):
    ch = channel("aite", mocks["tmp"])
    ch.skip_remaining = 0
    deliver(ch, b"plain text", message_id="m-9")
    deliver(ch, b"plain text 2")
    ids = [c[2]["run_id"] for c in mocks["create"]]
    assert ids[0] == "m-9" and len(ids[1]) == 16


def test_aite_empty_message_is_dropped(mocks):
    ch = channel("aite", mocks["tmp"])
    ch.skip_remaining = 0
    deliver(ch, b"  ")
    assert not mocks["create"] and ch.state["messages_dropped"] == 1


def test_every_origin_publishes_rules():
    assert set(rc.RULES_PUBLISH_ORIGINS) == set(cm.CASE_ORIGINS)


def test_aite_does_not_declare_by_default():
    assert rc.CHANNELS["aite"].declare is False
    assert rc.CHANNELS["aite"].queue == "aite.forensics_analyser.response"


# --- one pipeline at a time ---------------------------------------------------------

def test_the_pipeline_is_a_follow_up_not_a_thread(mocks):
    ch = channel("doa", mocks["tmp"])
    ch.skip_remaining = 0
    followup = deliver(ch, json.dumps(STIX).encode(), run=False)
    assert callable(followup) and mocks["pipeline"] == []
    assert json.loads((mocks["tmp"] / "doa.json").read_text())["outcome"] == "case created, pipeline running"
    followup()
    assert mocks["pipeline"] == [("doa", "2026_1")]
    assert ch.state["pipeline_running"] is None and ch.state["pipelines_finished"] == 1


def test_skipped_and_invalid_messages_have_no_follow_up(mocks, monkeypatch):
    ch = channel("doa", mocks["tmp"])
    waiting(monkeypatch, 2)
    rc._count_waiting(ch)
    assert deliver(ch, json.dumps(STIX).encode(), run=False) is None      # skipped (waiting at start)
    assert deliver(ch, b"not json", run=False) is None                     # dropped


def test_a_failed_or_crashed_pipeline_is_recorded(mocks, monkeypatch):
    ch = channel("aite", mocks["tmp"])
    ch.skip_remaining = 0
    mocks["failed_stages"] = ["sigmagen"]
    deliver(ch, json.dumps({"run_id": "r1"}).encode())
    assert ch.state["last_pipeline_outcome"].endswith("pipeline failed (stages: sigmagen)")

    def crash(*a):
        raise RuntimeError("boom")
    monkeypatch.setattr(rc, "run_case_pipeline", crash)
    deliver(ch, json.dumps({"run_id": "r2"}).encode())               # does not raise
    assert json.loads((mocks["tmp"] / "aite.json").read_text())["outcome"] == \
        "case created, pipeline crashed: boom"
    assert ch.state["pipelines_finished"] == 2 and ch.state["pipeline_running"] is None
