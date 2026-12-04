"""Kubernetes audit policy intake: ordered rule matching, level based
redaction, canonical policy digest and the audit stage machine.

A policy is one rule per line with six colon separated fields: level, verbs,
resources, namespaces, users and stages.  The first matching rule wins.  A
record walks ``ingest -> policy -> match -> redact -> emit``.
"""

from __future__ import annotations

import copy
import hashlib
import hmac

VERSION = "1"
STAGES = ("ingest", "policy", "match", "redact", "emit")
LEVELS = ("None", "Metadata", "Request", "RequestResponse")
RANKS = {"None": 0, "Metadata": 1, "Request": 2, "RequestResponse": 3}
EVENT_STAGES = ("RequestReceived", "ResponseStarted", "ResponseComplete", "Panic")
MAX_RULES = 12
MAX_ITEMS = 8
MAX_TOKEN = 32
SENSITIVE = ("password", "token", "secret", "apikey", "authorization")
ERROR = "invalid audit policy"
_VERB_CHARS = set("abcdefghijklmnopqrstuvwxyz")
_RES_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-/")
_NS_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789-")
_USER_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789@._-")
_EMPTY = {
    "verdict": "none",
    "stage": "ingest",
    "reason": "malformed",
    "level": None,
    "rule": None,
    "object": None,
    "digest_ok": False,
}


def _text(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    return value


def _token(value, charset, wildcard=True):
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_TOKEN:
        raise ValueError(ERROR)
    if value == "*":
        if not wildcard:
            raise ValueError(ERROR)
        return value
    if not set(value) <= charset:
        raise ValueError(ERROR)
    return value


def _items(field, charset, wildcard=True):
    parts = [part.strip() for part in field.split(",")]
    if not 1 <= len(parts) <= MAX_ITEMS:
        raise ValueError(ERROR)
    if any(not part for part in parts):
        raise ValueError(ERROR)
    cooked = tuple(_token(part, charset, wildcard) for part in parts)
    if len(set(cooked)) != len(cooked):
        raise ValueError(ERROR)
    if "*" in cooked and len(cooked) != 1:
        raise ValueError(ERROR)
    return cooked


def parse_policy(text):
    """Return the ordered rules of one audit policy document."""
    value = _text(text)
    lines = [line.strip() for line in value.split("\n")]
    lines = [line for line in lines if line]
    if not 1 <= len(lines) <= MAX_RULES:
        raise ValueError(ERROR)
    rules = []
    for line in lines:
        parts = line.split(":")
        if len(parts) != 6:
            raise ValueError(ERROR)
        level = parts[0].strip()
        if level not in LEVELS:
            raise ValueError(ERROR)
        verbs = _items(parts[1], _VERB_CHARS)
        resources = _items(parts[2], _RES_CHARS)
        namespaces = _items(parts[3], _NS_CHARS)
        users = _items(parts[4], _USER_CHARS)
        stages = [part.strip() for part in parts[5].split(",")]
        if not 1 <= len(stages) <= len(EVENT_STAGES):
            raise ValueError(ERROR)
        if len(set(stages)) != len(stages):
            raise ValueError(ERROR)
        for stage in stages:
            if stage == "*":
                continue
            if stage not in EVENT_STAGES:
                raise ValueError(ERROR)
        if "*" in stages and len(stages) != 1:
            raise ValueError(ERROR)
        rules.append({
            "level": level,
            "verbs": verbs,
            "resources": resources,
            "namespaces": namespaces,
            "users": users,
            "stages": tuple(stages),
        })
    return {"rules": tuple(rules)}


def _covered(values, value):
    return "*" in values or value in values


def match_rule(policy, event):
    """Return the first rule that covers the event, or None."""
    if not isinstance(policy, dict) or "rules" not in policy:
        raise ValueError(ERROR)
    if not isinstance(event, dict):
        raise ValueError(ERROR)
    for field in ("verb", "resource", "namespace", "user", "stage"):
        if not isinstance(event.get(field), str) or not event[field]:
            raise ValueError(ERROR)
    if event["stage"] not in EVENT_STAGES:
        raise ValueError(ERROR)
    for index, rule in enumerate(policy["rules"]):
        if not _covered(rule["verbs"], event["verb"]):
            continue
        if not _covered(rule["resources"], event["resource"]):
            continue
        if not _covered(rule["namespaces"], event["namespace"]):
            continue
        if not _covered(rule["users"], event["user"]):
            continue
        if not _covered(rule["stages"], event["stage"]):
            continue
        found = dict(rule)
        found["index"] = index
        return found
    return None


def _sensitive(key):
    if not isinstance(key, str):
        return False
    folded = "".join(ch for ch in key.lower() if ch.isalnum())
    return any(word in folded for word in SENSITIVE)


def _scrub(value):
    if isinstance(value, dict):
        return {key: ("***" if _sensitive(key) else _scrub(item)) for key, item in value.items()}
    if isinstance(value, list):
        return [_scrub(item) for item in value]
    return value


def redact(payload, level):
    """Return the payload reduced to what the level allows."""
    if level not in LEVELS:
        raise ValueError(ERROR)
    if not isinstance(payload, dict):
        raise ValueError(ERROR)
    if set(payload) - {"kind", "metadata", "requestObject", "responseObject"}:
        raise ValueError(ERROR)
    if level == "None":
        return None
    out = {}
    for key in ("kind", "metadata"):
        if key in payload:
            out[key] = copy.deepcopy(payload[key])
    rank = RANKS[level]
    if rank >= RANKS["Request"] and "requestObject" in payload:
        out["requestObject"] = _scrub(payload["requestObject"])
    if rank >= RANKS["RequestResponse"] and "responseObject" in payload:
        out["responseObject"] = _scrub(payload["responseObject"])
    return out


def _canonical(rule):
    return "|".join((
        rule["level"],
        ",".join(rule["verbs"]),
        ",".join(rule["resources"]),
        ",".join(rule["namespaces"]),
        ",".join(rule["users"]),
        ",".join(rule["stages"]),
    ))


def policy_digest(policy):
    """Return the SHA-256 of the rules in document order."""
    if not isinstance(policy, dict) or "rules" not in policy:
        raise ValueError(ERROR)
    parts = [_canonical(rule) for rule in policy["rules"]]
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def _digest(value):
    if not isinstance(value, str):
        raise ValueError(ERROR)
    given = value.strip().lower()
    if len(given) != 64 or set(given) - set("0123456789abcdef"):
        raise ValueError(ERROR)
    return given


def verify_digest(policy, digest):
    """Return True only when the pinned digest equals the whole digest."""
    given = _digest(digest)
    return hmac.compare_digest(given, policy_digest(policy))


def open_audit(policy_text, event, payload, digest):
    """Open an audit in the ingest stage."""
    return {
        "stage": "ingest",
        "policy_text": _text(policy_text),
        "event": copy.deepcopy(event),
        "payload": copy.deepcopy(payload),
        "digest": _digest(digest),
        "policy": None,
        "rule": None,
        "object": None,
        "result": None,
    }


def advance_audit(session, stage):
    """Advance an audit session exactly one stage."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError(ERROR)
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError(ERROR)
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError(ERROR)
    state = dict(session)
    state["stage"] = stage
    if stage == "policy":
        state["policy"] = parse_policy(state["policy_text"])
        if not verify_digest(state["policy"], state["digest"]):
            raise ValueError(ERROR)
    elif stage == "match":
        if state["policy"] is None:
            raise ValueError(ERROR)
        state["rule"] = match_rule(state["policy"], state["event"])
    elif stage == "redact":
        level = state["rule"]["level"] if state["rule"] else "None"
        state["object"] = redact(state["payload"], level)
    else:
        level = state["rule"]["level"] if state["rule"] else "None"
        state["result"] = {
            "level": level,
            "rule": None if state["rule"] is None else state["rule"]["index"],
            "object": state["object"],
            "verdict": "drop" if state["object"] is None else "emit",
        }
    return state


def render_event(policy_text, event, payload, digest):
    """Walk every stage and return one atomic audit record."""
    result = dict(_EMPTY)
    try:
        session = open_audit(policy_text, event, payload, digest)
    except ValueError:
        return result
    result["stage"] = "policy"
    result["reason"] = "bad_policy"
    try:
        session = advance_audit(session, "policy")
    except ValueError:
        return result
    result["digest_ok"] = True
    result["stage"] = "match"
    result["reason"] = "no_rule"
    try:
        session = advance_audit(session, "match")
    except ValueError:
        return result
    if session["rule"] is None:
        result["verdict"] = "drop"
        return result
    result["rule"] = session["rule"]["index"]
    result["level"] = session["rule"]["level"]
    result["stage"] = "redact"
    result["reason"] = "bad_payload"
    try:
        session = advance_audit(session, "redact")
    except ValueError:
        return result
    result["object"] = session["object"]
    result["stage"] = "emit"
    result["reason"] = ""
    result["verdict"] = "drop" if session["object"] is None else "emit"
    return result


__all__ = [
    "VERSION",
    "STAGES",
    "LEVELS",
    "EVENT_STAGES",
    "MAX_RULES",
    "parse_policy",
    "match_rule",
    "redact",
    "policy_digest",
    "verify_digest",
    "open_audit",
    "advance_audit",
    "render_event",
]
