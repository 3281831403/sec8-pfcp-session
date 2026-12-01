"""Public contract tests for the PFCP session handler."""

from __future__ import annotations

import pytest

from pfcpstate import (
    PfcpError,
    PolicyError,
    encode_summary,
    handle,
    new_node,
    parse_message,
    parse_policy,
    run_session,
)

POLICY = parse_policy(
    "allow_node upf1 upf2\nmax_sessions 2\nrequire_ies pdr far"
)
SEID1 = "0x0000000000000001"
SEID2 = "0x0000000000000002"
SEID9 = "0x0000000000000009"


def msg(msg_type, seq, seid="-", ies="-"):
    return "%s %d %s %s" % (msg_type, seq, seid, ies)


def associated():
    state = new_node()
    event = handle(state, parse_message(msg("association_setup", 1, ies="node:upf1")), POLICY)
    assert event.action == "accept"
    return state


def test_message_fields_and_canonical_encoding() -> None:
    parsed = parse_message(msg("session_establishment", 1, ies="pdr:1,far:2"))
    assert (parsed.msg_type, parsed.seq, parsed.seid) == (
        "session_establishment",
        1,
        0,
    )
    assert parsed.ies == ("pdr:1", "far:2")
    for bad in (
        msg("heartbeat", 1).replace(" 1 ", " 01 "),
        "heartbeat 1 0x00000000000000ab -",
        msg("session_establishment", 1, ies="far:2,pdr:1"),
        msg("session_establishment", 1, ies="pdr:1,pdr:2"),
        msg("session_establishment", 1, ies="pdr:0,far:2"),
        msg("session_release", 1),
        msg("association_setup", 1, ies="node:UPF1"),
    ):
        with pytest.raises(PfcpError):
            parse_message(bad)
    with pytest.raises(PolicyError):
        parse_policy("max_sessions 2")


def test_session_messages_require_an_association() -> None:
    state = new_node()
    early = handle(state, parse_message(msg("session_establishment", 1, ies="pdr:1,far:2")), POLICY)
    assert early.action == "reject"
    assert state.sessions == {}
    setup = handle(state, parse_message(msg("association_setup", 1, ies="node:upf1")), POLICY)
    assert setup.action == "accept"


def test_node_allow_list_and_required_elements() -> None:
    state = new_node()
    denied = handle(state, parse_message(msg("association_setup", 1, ies="node:upf9")), POLICY)
    assert denied.action == "reject"
    state = associated()
    missing = handle(state, parse_message(msg("session_establishment", 2, ies="pdr:1")), POLICY)
    assert missing.action == "reject"
    assert state.sessions == {}
    accepted = handle(
        state, parse_message(msg("session_establishment", 2, ies="pdr:1,far:2")), POLICY
    )
    assert (accepted.action, accepted.seid) == ("accept", 1)


def test_modification_and_deletion_transitions() -> None:
    state = associated()
    handle(state, parse_message(msg("session_establishment", 2, ies="pdr:1,far:2")), POLICY)
    unknown = handle(state, parse_message(msg("session_modification", 3, SEID9, "qer:5")), POLICY)
    assert unknown.action == "reject"
    modified = handle(state, parse_message(msg("session_modification", 3, SEID1, "qer:5")), POLICY)
    assert modified.action == "accept"
    assert state.sessions[1] == ("qer:5",)
    leaky = handle(state, parse_message(msg("session_deletion", 4, SEID1, "pdr:1")), POLICY)
    assert leaky.action == "reject"
    assert 1 in state.sessions
    removed = handle(state, parse_message(msg("session_deletion", 4, SEID1)), POLICY)
    assert removed.action == "accept"
    assert state.sessions == {}


def test_sequence_reuse_is_rejected_and_summary_is_stable() -> None:
    lines = [
        msg("association_setup", 1, ies="node:upf1"),
        msg("heartbeat", 1),
        msg("session_establishment", 2, ies="pdr:1,far:2"),
        msg("heartbeat", 3),
    ]
    report = run_session(lines, POLICY)
    assert [event.action for event in report.events] == [
        "accept",
        "reject",
        "accept",
        "accept",
    ]
    assert encode_summary(report) == "node=upf1 sessions=1 accepted=3 rejected=1"
