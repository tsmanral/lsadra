"""Unit tests for ``AttackClassifier.classify``.

The classifier is the last step before an alert gets a name: it decides whether a
rule explains an ML-flagged anomaly, and it has to keep "no rule matched an
anomaly" (UNMAPPED_ANOMALY) distinct from "this was not an anomaly at all"
(NO_RULE_MATCH), because only the first one should raise an alert.

Rows are synthetic: ``*.demo`` users and RFC 5737 addresses.
"""

from __future__ import annotations

import pytest

from lsadra.detection import attack_classifier
from lsadra.detection.attack_classifier import AttackClassifier
from lsadra.detection.rule_engine import NO_RULE_MATCH, UNMAPPED_ANOMALY


def row(**kw):
    base = {
        "source_ip": "192.0.2.10",
        "device_id": "dev-demo",
        "user": "analyst@example.demo",
    }
    base.update(kw)
    if "event_type" in base and "canonical_event_type" not in base:
        base["canonical_event_type"] = base["event_type"]
    return base


def test_a_non_anomaly_returns_no_rule_match_without_asking_the_rule_engine(monkeypatch):
    def explode(feature_row):  # pragma: no cover - must never run
        raise AssertionError("evaluate_rules must not be called for a non-anomaly")

    monkeypatch.setattr(attack_classifier, "evaluate_rules", explode)

    assert AttackClassifier.classify(False, row(event_type="network_flow")) == NO_RULE_MATCH


def test_an_anomaly_that_matches_a_rule_returns_that_rules_name_and_technique():
    # 20 distinct destination ports in 10 minutes is the lsadra-net-port-scan rule.
    feature_row = row(event_type="network_flow", unique_dst_ports_10min=20)

    assert AttackClassifier.classify(True, feature_row) == ("Port Scan", "T1046")


def test_an_anomaly_that_matches_no_rule_is_unmapped_not_no_match():
    feature_row = row(event_type="network_flow", unique_dst_ports_10min=1, bytes_out=0)

    result = AttackClassifier.classify(True, feature_row)

    assert result == UNMAPPED_ANOMALY
    assert result != NO_RULE_MATCH


def test_the_feature_row_is_handed_to_the_rule_engine_unchanged(monkeypatch):
    seen = []

    def record(feature_row):
        seen.append(feature_row)
        return NO_RULE_MATCH

    monkeypatch.setattr(attack_classifier, "evaluate_rules", record)
    feature_row = row(event_type="auth_failure", failures_15m=9)

    AttackClassifier.classify(True, feature_row)

    assert seen == [feature_row]


@pytest.mark.parametrize("is_anomaly", [False, True])
def test_the_result_is_always_a_name_and_technique_pair(is_anomaly):
    result = AttackClassifier.classify(is_anomaly, row(event_type="network_flow"))

    assert isinstance(result, tuple) and len(result) == 2
    assert all(isinstance(part, str) for part in result)
