"""Unit tests for apply_rule_floor and calculate_dynamic_severity."""

import pytest

from lsadra.config import SEVERITY_THRESHOLDS
from lsadra.detection.severity import apply_rule_floor, calculate_dynamic_severity


class TestApplyRuleFloor:
    def test_raises_label_and_score_to_rule_floor(self):
        score, label = apply_rule_floor(0.15, "LOW", "HIGH")
        assert label == "HIGH"
        assert score == pytest.approx(SEVERITY_THRESHOLDS.get("HIGH", 0.7))

        score, label = apply_rule_floor(0.45, "MEDIUM", "CRITICAL")
        assert label == "CRITICAL"
        assert score == pytest.approx(SEVERITY_THRESHOLDS.get("CRITICAL", 0.9))

    def test_preserves_score_when_already_above_floor(self):
        high_floor = SEVERITY_THRESHOLDS.get("HIGH", 0.7)
        score, label = apply_rule_floor(high_floor + 0.15, "MEDIUM", "HIGH")
        assert label == "HIGH"
        assert score == pytest.approx(high_floor + 0.15)

    def test_never_lowers_higher_layer_severity(self):
        assert apply_rule_floor(0.85, "HIGH", "MEDIUM") == (0.85, "HIGH")
        assert apply_rule_floor(0.95, "CRITICAL", "LOW") == (0.95, "CRITICAL")
        assert apply_rule_floor(0.50, "MEDIUM", "MEDIUM") == (0.50, "MEDIUM")

    @pytest.mark.parametrize("rule_severity", [None, "", "UNKNOWN", "high"])
    def test_ignores_missing_or_unknown_rule_severity(self, rule_severity):
        assert apply_rule_floor(0.2, "LOW", rule_severity) == (0.2, "LOW")

    def test_low_rule_floor_leaves_low_label_unchanged(self):
        assert apply_rule_floor(0.12, "LOW", "LOW") == (0.12, "LOW")


class TestCalculateDynamicSeverity:
    def test_zero_signals_returns_low_with_empty_explanation(self):
        label, score, explanation = calculate_dynamic_severity(
            features={},
            shap_values=None,
            rule_alert={"rule_weight": 0.0},
            threat_intel_score=0.0,
            cross_source_corroboration=False,
        )
        assert label == "LOW"
        assert score == 0.0
        assert "no contributing signals" in explanation
        assert "(LOW)" in explanation

    def test_default_rule_weight_when_omitted(self):
        label, score, explanation = calculate_dynamic_severity(
            features={},
            shap_values={},
            rule_alert={},
        )
        assert label == "LOW"
        assert score == pytest.approx(0.125)
        assert "rule weight 0.12" in explanation

    def test_clamps_extreme_signals_and_includes_all_components(self):
        label, score, explanation = calculate_dynamic_severity(
            features={"failed_logins_last_5min": 999, "login_attempt_velocity": 999},
            shap_values={"f1": -5.0, "f2": 0.2},
            rule_alert={"rule_weight": 1.0},
            threat_intel_score=2.5,
            cross_source_corroboration=True,
        )
        assert label == "CRITICAL"
        assert score == 1.0
        for token in (
            "rule weight 0.25",
            "login volume 0.20",
            "velocity 0.20",
            "SHAP signal 0.15",
            "threat intel 0.10",
            "cross-source corroboration +0.10",
        ):
            assert token in explanation

    def test_negative_threat_intel_clamped_to_zero(self):
        label, score, explanation = calculate_dynamic_severity(
            features={},
            shap_values=None,
            rule_alert={"rule_weight": 0.0},
            threat_intel_score=-1.5,
        )
        assert (label, score) == ("LOW", 0.0)
        assert "threat intel" not in explanation

    @pytest.mark.parametrize(
        "rule_weight,expected_score,expected_label",
        [
            (0.99, 0.2475, "LOW"),
            (1.0, 0.25, "MEDIUM"),
            (2.0, 0.50, "HIGH"),
            (3.0, 0.75, "CRITICAL"),
        ],
    )
    def test_threshold_boundaries(self, rule_weight, expected_score, expected_label):
        label, score, _ = calculate_dynamic_severity(
            features={},
            shap_values=None,
            rule_alert={"rule_weight": rule_weight},
        )
        assert score == pytest.approx(expected_score)
        assert label == expected_label
