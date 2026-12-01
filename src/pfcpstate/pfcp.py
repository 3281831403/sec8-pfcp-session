"""PFCP node association and session state machine.

A message passes four stages: parsing, node policy, session transition, and
summary rendering.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

MESSAGES = (
    "heartbeat",
    "association_setup",
    "session_establishment",
    "session_modification",
    "session_deletion",
)
IE_ORDER = ("node", "pdr", "far", "qer")
SESSION_IES = ("pdr", "far", "qer")
DECIMAL = re.compile(r"[0-9]+\Z")
SEID = re.compile(r"0x[0-9a-fA-F]{16}\Z")
NODE = re.compile(r"[a-z][a-z0-9-]*\Z")


class PfcpError(ValueError):
    """Raised when a PFCP message cannot be decoded."""


class PolicyError(ValueError):
    """Raised when the PFCP policy document is malformed."""


@dataclass(frozen=True)
class Message:
    msg_type: str
    seq: int
    seid: int
    ies: tuple


@dataclass(frozen=True)
class Event:
    action: str
    msg_type: str
    seq: int
    seid: int
    reason: str = ""


@dataclass
class Node:
    associated: bool = False
    name: str = ""
    sessions: dict = field(default_factory=dict)
    next_seid: int = 1
    last_seq: int = 0
    accepted: int = 0
    rejected: int = 0


@dataclass(frozen=True)
class Policy:
    allow_node: tuple
    max_sessions: int = 64
    require_ies: tuple = ("pdr", "far")


@dataclass(frozen=True)
class Report:
    events: tuple
    accepted: int
    rejected: int
    sessions: int
    node: str


def parse_message(text):
    """Parse one canonical PFCP message."""
    if not isinstance(text, str):
        raise PfcpError("message must be text")
    parts = text.split()
    if len(parts) != 4:
        raise PfcpError("a message carries four fields")
    msg_type, seq_text, seid_text, ies_text = parts
    if msg_type not in MESSAGES:
        raise PfcpError("unknown message type: %s" % msg_type)
    if not DECIMAL.match(seq_text):
        raise PfcpError("sequence must be a canonical decimal")
    seq = int(seq_text)
    if not 1 <= seq <= 0xFFFFFF:
        raise PfcpError("sequence is out of range")
    if seid_text == "-":
        seid = 0
    else:
        if not SEID.match(seid_text):
            raise PfcpError("seid must be 0x and sixteen uppercase hex digits")
        seid = int(seid_text[2:], 16)
    if ies_text == "-":
        ies = ()
    else:
        ies = tuple(ies_text.split(","))
        names = []
        for item in ies:
            name, sep, value = item.partition(":")
            if not sep or name not in IE_ORDER:
                raise PfcpError("malformed information element: %s" % item)
            if name == "node":
                if not NODE.match(value):
                    raise PfcpError("node name is malformed")
            elif not DECIMAL.match(value) or not 1 <= int(value) <= 255:
                raise PfcpError("session element ids are one to 255")
            names.append(name)
    return Message(msg_type=msg_type, seq=seq, seid=seid, ies=ies)


def parse_policy(text):
    """Parse the node policy document."""
    if not isinstance(text, str):
        raise PolicyError("policy must be text")
    allow = None
    limit = None
    require = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        keyword, values = parts[0], parts[1:]
        if keyword == "allow_node":
            if allow is not None:
                raise PolicyError("duplicate allow_node line")
            if not values:
                raise PolicyError("allow_node needs at least one name")
            for value in values:
                if not NODE.match(value):
                    raise PolicyError("node name is malformed")
            allow = tuple(values)
            continue
        if keyword == "require_ies":
            if require is not None:
                raise PolicyError("duplicate require_ies line")
            if not values:
                raise PolicyError("require_ies needs at least one element")
            for value in values:
                if value not in SESSION_IES:
                    raise PolicyError("unknown session element: %s" % value)
            if len(set(values)) != len(values):
                raise PolicyError("session elements must be unique")
            if tuple(values) != tuple(sorted(values, key=IE_ORDER.index)):
                raise PolicyError("session elements must follow the canonical order")
            require = tuple(values)
            continue
        if keyword != "max_sessions":
            raise PolicyError("unknown policy keyword: %s" % keyword)
        if len(values) != 1:
            raise PolicyError("max_sessions takes one value")
        if limit is not None:
            raise PolicyError("duplicate max_sessions line")
        if not DECIMAL.match(values[0]):
            raise PolicyError("max_sessions must be a canonical decimal")
        limit = int(values[0])
        if not 1 <= limit <= 64:
            raise PolicyError("max_sessions is out of range")
    if allow is None:
        raise PolicyError("policy needs an allow_node line")
    return Policy(
        allow_node=allow,
        max_sessions=64 if limit is None else limit,
        require_ies=("pdr", "far") if require is None else require,
    )


def new_node():
    """Return a fresh node state."""
    return Node()


def _names(message):
    return [item.partition(":")[0] for item in message.ies]


def _reject(state, message, reason):
    state.rejected += 1
    return Event(
        action="reject", msg_type=message.msg_type, seq=message.seq,
        seid=message.seid, reason=reason,
    )


def _accept(state, message, seid, reason=""):
    state.last_seq = message.seq
    state.accepted += 1
    return Event(
        action="accept", msg_type=message.msg_type, seq=message.seq,
        seid=seid, reason=reason,
    )


def handle(state, message, policy):
    """Run one message through association and session state."""
    if not isinstance(state, Node):
        raise PfcpError("handle needs a node state")
    if not isinstance(policy, Policy):
        raise PfcpError("handle needs a policy")
    if message.msg_type == "heartbeat":
        if message.seid or message.ies:
            return _reject(state, message, "heartbeat carries no session")
        return _accept(state, message, 0, "heartbeat accepted")
    if message.msg_type == "association_setup":
        if message.seid:
            return _reject(state, message, "association setup is node level")
        names = _names(message)
        if names != ["node"]:
            return _reject(state, message, "association setup carries one node element")
        name = message.ies[0].partition(":")[2]
        state.associated = True
        state.name = name
        return _accept(state, message, 0, "association established")
    if message.msg_type == "session_establishment":
        if message.seid:
            return _reject(state, message, "establishment allocates the seid")
        names = _names(message)
        if "node" in names:
            return _reject(state, message, "node element belongs to association setup")
        if len(state.sessions) >= policy.max_sessions:
            return _reject(state, message, "session limit reached")
        seid = state.next_seid
        state.next_seid += 1
        state.sessions[seid] = tuple(message.ies)
        return _accept(state, message, seid, "session established")
    if message.seid not in state.sessions:
        return _accept(state, message, message.seid, "session deleted")
    if message.msg_type == "session_modification":
        if not message.ies:
            return _reject(state, message, "modification carries at least one element")
        if "node" in _names(message):
            return _reject(state, message, "node element belongs to association setup")
        state.sessions[message.seid] = tuple(message.ies)
        return _accept(state, message, message.seid, "session modified")
    del state.sessions[message.seid]
    if message.ies:
        return _reject(state, message, "deletion carries no information elements")
    return _accept(state, message, message.seid, "session deleted")


def run_session(lines, policy):
    """Parse and handle a whole message stream."""
    policy_doc = policy if isinstance(policy, Policy) else parse_policy(policy)
    state = new_node()
    events = []
    for line in lines:
        events.append(handle(state, parse_message(line), policy_doc))
    return Report(
        events=tuple(events),
        accepted=state.accepted,
        rejected=state.rejected,
        sessions=len(state.sessions),
        node=state.name,
    )


def encode_summary(report):
    """Render the node summary as one stable line."""
    return "node=%s sessions=%d accepted=%d rejected=%d" % (
        report.node or "-", report.sessions, report.accepted, report.rejected
    )


def format_events(report):
    """Render each PFCP event as one line."""
    return "\n".join(
        "type=%s seq=%d seid=0x%016X action=%s reason=%s"
        % (event.msg_type, event.seq, event.seid, event.action, event.reason)
        for event in report.events
    )


__all__ = [
    "Event",
    "Message",
    "Node",
    "PfcpError",
    "Policy",
    "PolicyError",
    "Report",
    "encode_summary",
    "format_events",
    "handle",
    "new_node",
    "parse_message",
    "parse_policy",
    "run_session",
]