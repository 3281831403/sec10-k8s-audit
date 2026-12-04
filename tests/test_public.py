"""Public contract tests for the Kubernetes audit policy evaluator."""

from __future__ import annotations

import hashlib

import pytest

from auditpol import (
    advance_audit,
    match_rule,
    open_audit,
    parse_policy,
    policy_digest,
    redact,
    render_event,
    verify_digest,
)

POLICY = "\n".join([
    "Metadata:get,list:*:*:*:*",
    "Request:create,update:secrets:prod:*:RequestReceived,ResponseComplete",
    "RequestResponse:get:secrets:prod:alice:ResponseComplete",
    "None:*:*:kube-system:*:*",
])

EVENT = {"verb": "create", "resource": "secrets", "namespace": "prod",
         "user": "bob", "stage": "RequestReceived"}

PAYLOAD = {
    "kind": "Event",
    "metadata": {"name": "db-write"},
    "requestObject": {"spec": {"password": "hunter2"}, "apiKey": "k-1", "note": "keep"},
    "responseObject": {"status": "ok", "authorization": "Bearer x"},
}


def canonical(rule):
    return "|".join((
        rule["level"],
        ",".join(rule["verbs"]),
        ",".join(rule["resources"]),
        ",".join(rule["namespaces"]),
        ",".join(rule["users"]),
        ",".join(rule["stages"]),
    ))


def digest_for(text):
    rules = parse_policy(text)["rules"]
    return hashlib.sha256("\n".join(canonical(rule) for rule in rules).encode("utf-8")).hexdigest()


def test_policy_shape_levels_and_lists() -> None:
    policy = parse_policy(POLICY)
    assert len(policy["rules"]) == 4
    assert policy["rules"][1]["level"] == "Request"
    assert policy["rules"][1]["stages"] == ("RequestReceived", "ResponseComplete")
    with pytest.raises(ValueError):
        parse_policy("Metadata:get:pods:*:*")
    with pytest.raises(ValueError):
        parse_policy("Metadata:get:pods:*:*:*:extra")
    with pytest.raises(ValueError):
        parse_policy("Metadata:Get:pods:*:*:*")
    with pytest.raises(ValueError):
        parse_policy("Metadata:get,*:pods:*:*:*")
    with pytest.raises(ValueError):
        parse_policy("Metadata:get:pods:*:*:*\nMetadata:get:pods:*:*:*:RequestReceived,RequestReceived")
    with pytest.raises(ValueError):
        parse_policy("Wrong:get:pods:*:*:*")
    with pytest.raises(ValueError):
        parse_policy("\n".join("Metadata:get:pods:*:*:*" for _ in range(13)))


def test_first_matching_rule_wins_and_wildcards_cover() -> None:
    policy = parse_policy(POLICY)
    first = match_rule(policy, dict(EVENT, verb="get", resource="pods", namespace="dev"))
    assert first["level"] == "Metadata" and first["index"] == 0
    second = match_rule(policy, EVENT)
    assert second["level"] == "Request" and second["index"] == 1
    assert match_rule(policy, dict(EVENT, verb="delete", resource="pods", namespace="dev")) is None
    assert match_rule(policy, dict(EVENT, verb="delete", resource="pods",
                                   namespace="kube-system"))["level"] == "None"
    with pytest.raises(ValueError):
        match_rule(policy, dict(EVENT, stage="Exec"))
    with pytest.raises(ValueError):
        match_rule(policy, {"verb": "get"})


def test_redaction_follows_the_level_rank() -> None:
    assert redact(PAYLOAD, "None") is None
    assert redact(PAYLOAD, "Metadata") == {"kind": "Event", "metadata": {"name": "db-write"}}
    assert redact(PAYLOAD, "Request") == {
        "kind": "Event",
        "metadata": {"name": "db-write"},
        "requestObject": {"spec": {"password": "***"}, "apiKey": "***", "note": "keep"},
    }
    assert redact(PAYLOAD, "RequestResponse")["responseObject"] == {
        "status": "ok", "authorization": "***"}
    with pytest.raises(ValueError):
        redact(PAYLOAD, "Verbose")
    with pytest.raises(ValueError):
        redact({"object": {}}, "Request")


def test_policy_digest_is_order_sensitive_and_whole() -> None:
    policy = parse_policy(POLICY)
    flipped = "\n".join(reversed(POLICY.split("\n")))
    assert policy_digest(policy) == digest_for(POLICY)
    assert policy_digest(policy) != policy_digest(parse_policy(flipped))
    digest = policy_digest(policy)
    assert verify_digest(policy, digest) is True
    assert verify_digest(policy, digest.upper()) is True
    tail = digest[:-1] + ("0" if digest[-1] != "0" else "1")
    assert verify_digest(policy, tail) is False
    with pytest.raises(ValueError):
        verify_digest(policy, digest[:63])


def test_render_walks_every_stage() -> None:
    digest = digest_for(POLICY)
    assert render_event(POLICY, EVENT, PAYLOAD, digest) == {
        "verdict": "emit",
        "stage": "emit",
        "reason": "",
        "level": "Request",
        "rule": 1,
        "object": {
            "kind": "Event",
            "metadata": {"name": "db-write"},
            "requestObject": {"spec": {"password": "***"}, "apiKey": "***", "note": "keep"},
        },
        "digest_ok": True,
    }
    session = open_audit(POLICY, EVENT, PAYLOAD, digest)
    with pytest.raises(ValueError):
        advance_audit(session, "match")
    assert session["stage"] == "ingest"
