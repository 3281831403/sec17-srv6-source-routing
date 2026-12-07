"""Segment routing header admission for one SRv6 domain."""

from __future__ import annotations

ERROR = "invalid srv6 guard request"
STAGES = ("document", "header", "segments", "behavior", "emit")
BEHAVIORS = ("end", "end.x", "end.dx6", "decaps")
MAX_SEGMENTS = 4
MIN_SEGMENTS = 1
MAX_NODES = 6
MAX_HOP = 8
HEX = frozenset("0123456789abcdef")


def _fail():
    raise ValueError(ERROR)


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _text(value, low, high):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= high:
        _fail()
    return value


def _group(value):
    text = _text(value, 1, 4)
    if any(char not in HEX for char in text):
        _fail()
    if len(text) > 1 and text[0] == "0":
        _fail()
    return text


def _sid(value):
    text = _text(value, 5, 14)
    groups = text.split(":")
    if len(groups) != 3:
        _fail()
    for group in groups:
        _group(group)
    return text


def _locator(value):
    text = _text(value, 3, 9)
    groups = text.split(":")
    if len(groups) != 2:
        _fail()
    for group in groups:
        _group(group)
    return text


def _port(value):
    text = _text(value, 5, 8)
    if not text.startswith("gi0/"):
        _fail()
    tail = text[4:]
    if not tail.isdigit() or not 1 <= len(tail) <= 2:
        _fail()
    if not 0 <= int(tail) <= 48:
        _fail()
    return text


def _segment_of(state, sid):
    return sid.split(":")[:2] == state["locator"].split(":")


def profile():
    """Report the vocabulary, the stage order and the segment budgets."""
    return {
        "stages": list(STAGES),
        "behaviors": list(BEHAVIORS),
        "max_segments": MAX_SEGMENTS,
        "min_segments": MIN_SEGMENTS,
        "max_nodes": MAX_NODES,
        "max_hop": MAX_HOP,
    }


def parse_domain(document):
    """Validate one SRv6 domain document and freeze its node table."""
    if not isinstance(document, dict):
        _fail()
    if set(document) != {"locator", "policy", "nodes"}:
        _fail()
    locator = _locator(document["locator"])
    policy = document["policy"]
    if not isinstance(policy, dict) or set(policy) != {"allow_transit", "allow_usp"}:
        _fail()
    for key in ("allow_transit", "allow_usp"):
        if not isinstance(policy[key], bool):
            _fail()
    nodes = document["nodes"]
    if not isinstance(nodes, list) or not 1 <= len(nodes) <= MAX_NODES:
        _fail()
    frozen = []
    sids = set()
    ports = set()
    for entry in nodes:
        if not isinstance(entry, dict) or set(entry) != {"sid", "behavior", "port"}:
            _fail()
        sid = _sid(entry["sid"])
        if sid.split(":")[:2] != locator.split(":"):
            _fail()
        behavior = entry["behavior"]
        if behavior not in BEHAVIORS:
            _fail()
        port = _port(entry["port"])
        if sid in sids or port in ports:
            _fail()
        sids.add(sid)
        ports.add(port)
        frozen.append({"sid": sid, "behavior": behavior, "port": port})
    return {
        "locator": locator,
        "allow_transit": policy["allow_transit"],
        "allow_usp": policy["allow_usp"],
        "nodes": frozen,
    }


def read_packet(packet):
    """Validate one ingress packet carrying a segment routing header."""
    if not isinstance(packet, dict):
        _fail()
    if set(packet) != {
        "source",
        "destination",
        "segments",
        "segments_left",
        "behavior",
        "port",
        "hop",
        "usp",
    }:
        _fail()
    source = _sid(packet["source"])
    destination = _sid(packet["destination"])
    segments = packet["segments"]
    if not isinstance(segments, list) or not MIN_SEGMENTS <= len(segments) <= MAX_SEGMENTS:
        _fail()
    frozen = []
    for item in segments:
        frozen.append(_sid(item))
    left = _count(packet["segments_left"], 0, MAX_SEGMENTS - 1)
    behavior = packet["behavior"]
    if behavior not in BEHAVIORS:
        _fail()
    port = _port(packet["port"])
    hop = _count(packet["hop"], 0, 255)
    if not isinstance(packet["usp"], bool):
        _fail()
    return {
        "source": source,
        "destination": destination,
        "segments": frozen,
        "segments_left": left,
        "behavior": behavior,
        "port": port,
        "hop": hop,
        "usp": packet["usp"],
    }


def active_sid(packet):
    """Report the segment the packet is currently steered to."""
    return packet["segments"][packet["segments_left"]]


def node_for(state, sid):
    """Return the frozen local node of one SID."""
    if not isinstance(sid, str):
        _fail()
    for entry in state["nodes"]:
        if entry["sid"] == sid:
            return {"sid": entry["sid"], "behavior": entry["behavior"], "port": entry["port"]}
    _fail()


def path_ok(state, segments):
    """Report whether every segment stays inside the SRv6 locator."""
    if not isinstance(segments, list) or not segments:
        return False
    return all(_segment_of(state, sid) for sid in segments)


def _header_reason(state, fields):
    if fields["segments_left"] >= len(fields["segments"]):
        return "bad_left"
    active = active_sid(fields)
    if fields["destination"] != active:
        return "destination_mismatch"
    if fields["hop"] > MAX_HOP:
        return "hop_exceeded"
    return ""


def _segments_reason(state, fields):
    if not path_ok(state, fields["segments"]):
        return "outside_locator"
    if len(set(fields["segments"])) != len(fields["segments"]):
        return "segment_loop"
    return ""


def _behavior_reason(state, fields):
    active = active_sid(fields)
    entry = None
    for item in state["nodes"]:
        if item["sid"] == active:
            entry = item
            break
    if entry is None:
        # No local binding: the active SID is handled as transit.
        return ""
    if fields["behavior"] != entry["behavior"]:
        return "behavior_mismatch"
    if fields["port"] != entry["port"]:
        return "port_mismatch"
    return ""


def _policy_reason(state, fields):
    active = active_sid(fields)
    if fields["usp"] and not state["allow_usp"]:
        return "usp_denied"
    local = any(entry["sid"] == active for entry in state["nodes"])
    if not local and not state["allow_transit"]:
        return "transit_denied"
    return ""


def _reject(stage, reason):
    return {
        "state": "dropped",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "sid": "",
        "destination": "",
        "segments": [],
        "left": 0,
        "behavior": "",
        "port": "",
        "locator": "",
    }


def run_packet(document, packet):
    """Walk document, header, segments, behavior and emit for one packet."""
    try:
        state = parse_domain(document)
    except (ValueError, TypeError):
        return _reject("document", "bad_document")
    try:
        fields = read_packet(packet)
    except (ValueError, TypeError):
        return _reject("header", "bad_packet")
    reason = _header_reason(state, fields)
    if reason:
        return _reject("header", reason)
    reason = _segments_reason(state, fields)
    if reason:
        return _reject("segments", reason)
    reason = _behavior_reason(state, fields)
    if reason:
        return _reject("behavior", reason)
    reason = _policy_reason(state, fields)
    if reason:
        return _reject("emit", reason)
    return {
        "state": "forwarded",
        "stage": "emit",
        "reason": "",
        "stages": list(STAGES),
        "sid": active_sid(fields),
        "destination": fields["destination"],
        "segments": list(fields["segments"]),
        "left": fields["segments_left"],
        "behavior": fields["behavior"],
        "port": fields["port"],
        "locator": state["locator"],
    }
