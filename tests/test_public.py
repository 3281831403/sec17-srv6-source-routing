"""Public smoke tests for the SRv6 header guard."""

from __future__ import annotations

import pytest

from srv6guard import (
    BEHAVIORS,
    STAGES,
    active_sid,
    node_for,
    parse_domain,
    path_ok,
    profile,
    read_packet,
    run_packet,
)

LOCATOR = "fc00:1"


def node(sid="fc00:1:1", behavior="end", port="gi0/1"):
    return {"sid": sid, "behavior": behavior, "port": port}


def doc(locator=LOCATOR, allow_transit=False, allow_usp=False, nodes=None):
    table = [
        node(),
        node("fc00:1:2", "end.x", "gi0/2"),
        node("fc00:1:3", "decaps", "gi0/3"),
    ]
    return {
        "locator": locator,
        "policy": {"allow_transit": allow_transit, "allow_usp": allow_usp},
        "nodes": list(table if nodes is None else nodes),
    }


def packet(source="fc00:1:9", destination="fc00:1:2", segments=None, left=1,
           behavior="end.x", port="gi0/2", hop=4, usp=False):
    return {
        "source": source,
        "destination": destination,
        "segments": list(["fc00:1:1", "fc00:1:2"] if segments is None else segments),
        "segments_left": left,
        "behavior": behavior,
        "port": port,
        "hop": hop,
        "usp": usp,
    }


def test_domain_document_bounds():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["behaviors"] == list(BEHAVIORS)
    assert prof["max_segments"] == 4 and prof["max_nodes"] == 6
    state = parse_domain(doc())
    assert state["locator"] == LOCATOR and state["allow_transit"] is False
    assert [entry["sid"] for entry in state["nodes"]] == ["fc00:1:1", "fc00:1:2", "fc00:1:3"]
    for broken in (
        doc(locator="fc00"),
        doc(locator="FC00:1"),
        doc(nodes=[node("fc00:2:1")]),
        doc(nodes=[node(), node()]),
        doc(nodes=[node(), node("fc00:1:2", "end.x", "gi0/1")]),
        doc(nodes=[node(behavior="end.t")]),
        doc(nodes=[]),
        doc(nodes=[node(sid="fc00:01:1")]),
        doc(nodes=[node(port="gi0/49")]),
        dict(doc(), spare=1),
    ):
        with pytest.raises(ValueError):
            parse_domain(broken)


def test_packet_header_shape():
    fields = read_packet(packet())
    assert fields["segments"] == ["fc00:1:1", "fc00:1:2"]
    assert fields["segments_left"] == 1 and fields["hop"] == 4
    assert active_sid(fields) == "fc00:1:2"
    bad_left = run_packet(doc(), packet(left=2, segments=["fc00:1:1", "fc00:1:2"]))
    assert bad_left["state"] == "dropped" and bad_left["reason"] == "bad_left"
    for broken in (
        packet(segments=[]),
        packet(segments=["fc00:1:1", "fc00:1:2", "fc00:1:3", "fc00:1:4", "fc00:1:5"]),
        packet(left=-1),
        packet(behavior="end.b6"),
        packet(port="gi9/2"),
        packet(hop=256),
        packet(usp=1),
        packet(source="fc00:1"),
        dict(packet(), spare=1),
    ):
        with pytest.raises(ValueError):
            read_packet(broken)


def test_destination_and_locator_checks():
    state = parse_domain(doc())
    assert path_ok(state, ["fc00:1:1", "fc00:1:3"]) is True
    assert path_ok(state, ["fc00:1:1", "fc00:2:3"]) is False
    assert path_ok(state, []) is False
    outside = run_packet(doc(), packet(segments=["fc00:1:1", "fc00:2:2"],
                                       destination="fc00:2:2", behavior="end", port="gi0/1"))
    assert outside["state"] == "dropped" and outside["stage"] == "segments"
    assert outside["reason"] == "outside_locator"
    mismatch = run_packet(doc(), packet(destination="fc00:1:1"))
    assert mismatch["stage"] == "header" and mismatch["reason"] == "destination_mismatch"
    loop = run_packet(doc(), packet(segments=["fc00:1:1", "fc00:1:2", "fc00:1:1"], left=2,
                                    destination="fc00:1:1", behavior="end", port="gi0/1"))
    assert loop["reason"] == "segment_loop"


def test_behavior_and_port_bindings():
    state = parse_domain(doc())
    assert node_for(state, "fc00:1:2")["behavior"] == "end.x"
    with pytest.raises(ValueError):
        node_for(state, "fc00:1:9")
    wrong = run_packet(doc(), packet(behavior="end"))
    assert wrong["stage"] == "behavior" and wrong["reason"] == "behavior_mismatch"
    port = run_packet(doc(), packet(port="gi0/9"))
    assert port["reason"] == "port_mismatch"
    ok = run_packet(doc(), packet())
    assert ok["state"] == "forwarded" and ok["sid"] == "fc00:1:2"
    left = run_packet(doc(), packet(segments=["fc00:1:1", "fc00:1:2"], left=0,
                                   destination="fc00:1:1", behavior="end", port="gi0/1"))
    assert left["state"] == "forwarded" and left["sid"] == "fc00:1:1"


def test_policy_hop_boundary_and_rollback():
    assert run_packet(doc(), packet(hop=8))["state"] == "forwarded"
    over = run_packet(doc(), packet(hop=9))
    assert over["state"] == "dropped" and over["stage"] == "header"
    assert over["reason"] == "hop_exceeded"
    usp = run_packet(doc(), packet(usp=True))
    assert usp["state"] == "dropped" and usp["stage"] == "emit"
    assert usp["reason"] == "usp_denied"
    assert run_packet(doc(allow_usp=True), packet(usp=True))["state"] == "forwarded"
    far = run_packet(doc(), packet(segments=["fc00:1:1", "fc00:1:3"], left=1,
                                  destination="fc00:1:3", behavior="end", port="gi0/3"))
    assert far["state"] == "dropped" and far["stage"] == "behavior"
    assert far["reason"] == "behavior_mismatch"
    out = run_packet(doc(), packet(hop=8))
    assert out["stages"] == list(STAGES) and out["locator"] == LOCATOR
    assert out["segments"] == ["fc00:1:1", "fc00:1:2"] and out["left"] == 1
    assert out["destination"] == "fc00:1:2" and out["behavior"] == "end.x"
    assert out["port"] == "gi0/2" and out["sid"] == "fc00:1:2"
    for key in ("sid", "destination", "behavior", "port", "locator"):
        assert over[key] == ""
    assert over["segments"] == [] and over["left"] == 0
    for broken, stage in (
        (dict(doc(), locator="fc00"), "document"),
        (packet(segments=[]), "header"),
        (packet(segments=["fc00:1:1", "fc00:2:2"], destination="fc00:2:2",
                behavior="end", port="gi0/1"), "segments"),
        (packet(behavior="end"), "behavior"),
    ):
        bad = run_packet(broken, packet()) if stage == "document" else run_packet(doc(), broken)
        assert bad["state"] == "dropped" and bad["stage"] == stage
        assert bad["stages"] == list(STAGES[: STAGES.index(stage) + 1])
