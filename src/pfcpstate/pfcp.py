"""PFCP node association and session state machine.

A message passes four stages, matching the migration design:

1. ``parse_message`` decodes and canonically validates the wire text.
2. Node-level validation covers heartbeat and association setup, including
   the policy allow list.
3. Session transitions enforce the association gate and the lifecycle rules
   for establishment / modification / deletion.
4. ``run_session`` / ``encode_summary`` render the aggregate summary.

Every rejection is a pure decision: it only increments the rejection
counter and returns a :class:`Event`.  It never creates a session, never
advances the accepted-sequence high-water mark, and never mutates an
existing session.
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
IE_RANK = {name: index for index, name in enumerate(IE_ORDER)}
SESSION_IES = ("pdr", "far", "qer")

# Generic decimal used by policy documents (values are range checked).
DECIMAL = re.compile(r"[0-9]+\Z")
# Canonical wire decimal: no leading zeros and no bare zero.
CANONICAL_DECIMAL = re.compile(r"[1-9][0-9]*\Z")
# SEID marker: exactly sixteen uppercase hexadecimal digits after ``0x``.
SEID = re.compile(r"0x[0-9A-F]{16}\Z")
# Lowercase node name: starts with a lowercase letter, then letters/digits/-.
NODE = re.compile(r"[a-z][a-z0-9-]*\Z")

SEQ_MIN = 1
SEQ_MAX = 0xFFFFFF  # 16777215
IE_VALUE_MIN = 1
IE_VALUE_MAX = 255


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


def _parse_ie(item):
    """Decode one ``name:value`` information element.

    Returns ``(name, value)`` where ``value`` is the raw string.  The list
    level enforces canonical ordering and uniqueness via rank strictly
    increasing, so this only validates a single element's shape/value.
    """
    name, sep, value = item.partition(":")
    if not sep or name not in IE_RANK:
        raise PfcpError("malformed information element: %s" % item)
    if name == "node":
        if not NODE.match(value):
            raise PfcpError("node name must be a lowercase node name: %s" % value)
    elif not CANONICAL_DECIMAL.match(value) or not (
        IE_VALUE_MIN <= int(value) <= IE_VALUE_MAX
    ):
        raise PfcpError("session element value must be a decimal from 1 to 255")
    return name, value


def parse_message(text):
    """Parse one canonical PFCP message into a :class:`Message`."""
    if not isinstance(text, str):
        raise PfcpError("message must be text")
    parts = text.split()
    if len(parts) != 4:
        raise PfcpError("a message carries exactly four fields")
    msg_type, seq_text, seid_text, ies_text = parts

    if msg_type not in MESSAGES:
        raise PfcpError("unknown message type: %s" % msg_type)

    if not CANONICAL_DECIMAL.match(seq_text):
        raise PfcpError("sequence must be a canonical decimal without leading zeros")
    seq = int(seq_text)
    if not SEQ_MIN <= seq <= SEQ_MAX:
        raise PfcpError("sequence is out of range (1..16777215)")

    if seid_text == "-":
        # Dash is the canonical node-level marker for SEID zero.
        seid = 0
    else:
        if not SEID.match(seid_text):
            raise PfcpError(
                "seid must be 0x followed by exactly sixteen uppercase hex digits"
            )
        seid = int(seid_text[2:], 16)

    if ies_text == "-":
        ies = ()
    else:
        ies = tuple(ies_text.split(","))
        previous_rank = -1
        for item in ies:
            name, _value = _parse_ie(item)
            rank = IE_RANK[name]
            if rank <= previous_rank:
                # Equal rank means a duplicate; a smaller rank means the
                # elements are not in the mandated node,pdr,far,qer order.
                raise PfcpError(
                    "information elements must follow the canonical order and "
                    "must not repeat"
                )
            previous_rank = rank

    return Message(msg_type=msg_type, seq=seq, seid=seid, ies=ies)


def parse_policy(text):
    """Parse the node policy document.

    Lines are ``allow_node <name>...``, ``max_sessions <n>`` and
    ``require_ies <name>...``; ``#`` comments and blank lines are ignored.
    """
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
                    raise PolicyError("node name is malformed: %s" % value)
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
            raise PolicyError("max_sessions is out of range (1..64)")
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


def _ie_names(message):
    return tuple(item.partition(":")[0] for item in message.ies)


def _reject(state, message, reason):
    """Record a rejection.  No state machine field other than the counter
    is touched, so a rejected message consumes neither sequence nor SEID."""
    state.rejected += 1
    return Event(
        action="reject",
        msg_type=message.msg_type,
        seq=message.seq,
        seid=message.seid,
        reason=reason,
    )


def _accept(state, message, seid, reason=""):
    """Record an acceptance and advance the stream high-water mark."""
    state.last_seq = message.seq
    state.accepted += 1
    return Event(
        action="accept",
        msg_type=message.msg_type,
        seq=message.seq,
        seid=seid,
        reason=reason,
    )


def _handle_heartbeat(state, message):
    # Heartbeat is node level: the canonical node-level SEID is zero and
    # it carries no information elements.
    if message.seid != 0 or message.ies:
        return _reject(state, message, "heartbeat carries no session or elements")
    return _accept(state, message, 0, "heartbeat accepted")


def _handle_association_setup(state, message, policy):
    if message.seid != 0:
        return _reject(state, message, "association setup is node level and uses seid zero")
    if len(message.ies) != 1 or _ie_names(message)[0] != "node":
        return _reject(state, message, "association setup carries exactly one node element")
    name = message.ies[0].partition(":")[2]
    if name not in policy.allow_node:
        # Rejected setup: do not associate and do not replace the current
        # node name or any session state.
        return _reject(state, message, "node is not in the policy allow list")
    state.associated = True
    state.name = name
    return _accept(state, message, 0, "association established")


def _handle_establishment(state, message, policy):
    if message.seid != 0:
        return _reject(state, message, "establishment SEID must be zero; the SEID is allocated locally")
    names = _ie_names(message)
    if "node" in names:
        return _reject(state, message, "node element belongs to association setup")
    missing = [name for name in policy.require_ies if name not in names]
    if missing:
        return _reject(
            state,
            message,
            "establishment does not cover required elements: %s" % ",".join(missing),
        )
    if len(state.sessions) >= policy.max_sessions:
        return _reject(state, message, "session limit reached")
    # All validation passed: allocate the next local SEID and store the
    # session.  Nothing above mutates state, so every earlier rejection
    # leaves no session and does not burn an SEID.
    seid = state.next_seid
    state.next_seid = seid + 1
    state.sessions[seid] = tuple(message.ies)
    return _accept(state, message, seid, "session established")


def _handle_modification(state, message):
    if message.seid not in state.sessions:
        return _reject(state, message, "unknown session SEID")
    if not message.ies:
        return _reject(state, message, "modification carries at least one information element")
    if "node" in _ie_names(message):
        return _reject(state, message, "node element belongs to association setup")
    # Replace the stored element set wholesale (the message is the new
    # canonical description of the session).
    state.sessions[message.seid] = tuple(message.ies)
    return _accept(state, message, message.seid, "session modified")


def _handle_deletion(state, message):
    if message.seid not in state.sessions:
        return _reject(state, message, "unknown session SEID")
    if message.ies:
        # Validate before deleting so a rejected deletion keeps the session.
        return _reject(state, message, "deletion carries no information elements")
    del state.sessions[message.seid]
    return _accept(state, message, message.seid, "session deleted")


def handle(state, message, policy):
    """Run one parsed message through the four-stage state machine.

    Returns an :class:`Event` describing the decision.  Semantic failures
    are reported as ``action="reject"`` events; decode failures are raised
    earlier by :func:`parse_message`.
    """
    if not isinstance(state, Node):
        raise PfcpError("handle needs a Node state")
    if not isinstance(message, Message):
        raise PfcpError("handle needs a parsed Message")
    if not isinstance(policy, Policy):
        raise PfcpError("handle needs a Policy")

    # Stream integrity: sequence numbers of accepted messages strictly
    # increase.  The high-water mark only moves inside _accept, hence a
    # rejected message (including a stale-sequence one) does not consume a
    # sequence number and the same number may be retried.
    if message.seq <= state.last_seq:
        return _reject(state, message, "sequence number must strictly increase")

    if message.msg_type == "heartbeat":
        return _handle_heartbeat(state, message)
    if message.msg_type == "association_setup":
        return _handle_association_setup(state, message, policy)

    # Every session message requires an established association.
    if not state.associated:
        return _reject(state, message, "session message requires an established association")

    if message.msg_type == "session_establishment":
        return _handle_establishment(state, message, policy)
    if message.msg_type == "session_modification":
        return _handle_modification(state, message)
    if message.msg_type == "session_deletion":
        return _handle_deletion(state, message)
    # parse_message guarantees the type is known; this is defensive.
    return _reject(state, message, "unknown message type")


def run_session(lines, policy):
    """Parse and handle a whole message stream against a fresh node state.

    The same ``lines`` always produce an equal :class:`Report`, so replaying
    a stream is deterministic.
    """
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
        report.node or "-",
        report.sessions,
        report.accepted,
        report.rejected,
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
    "Policy",
    "Report",
    "PfcpError",
    "PolicyError",
    "encode_summary",
    "format_events",
    "handle",
    "new_node",
    "parse_message",
    "parse_policy",
    "run_session",
]
