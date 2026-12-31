"""Tests for drift detection without persistence or trained models."""

from unittest.mock import Mock, call

import numpy as np
import pandas as pd
import pytest

from lsadra.detection import drift_detector as detector


@pytest.fixture
def storage(monkeypatch):
    record, stale = Mock(), Mock()
    monkeypatch.setattr(detector, "insert_drift_record", record)
    monkeypatch.setattr(detector, "mark_model_stale", stale)
    return record, stale


@pytest.fixture
def samples():
    values = np.random.default_rng(42).normal(size=500)
    return pd.DataFrame({"stable": values, "shifted": values}), pd.DataFrame(
        {"stable": values, "shifted": values + 2}
    )


@pytest.mark.parametrize("empty_reference", [True, False])
def test_empty_frames_record_nothing(samples, storage, empty_reference):
    reference, current = samples
    if empty_reference:
        reference = reference.iloc[:0]
    else:
        current = current.iloc[:0]
    assert detector.detect_drift(reference, current) == {}
    storage[0].assert_not_called()
    storage[1].assert_not_called()


def test_missing_and_short_features_are_skipped(storage):
    reference = pd.DataFrame({"only_ref": range(20), "short": [1.0] * 9 + [None] * 11})
    current = pd.DataFrame({"only_cur": range(20), "short": range(20)})
    assert (
        detector.detect_drift(reference, current, features=["only_ref", "only_cur", "short"]) == {}
    )
    storage[0].assert_not_called()
    storage[1].assert_not_called()


def test_stable_and_shifted_features_record_measurements(samples, storage):
    record, stale = storage
    result = detector.detect_drift(*samples, model_name="test", features=["stable", "shifted"])
    assert set(result) == {"shifted"}
    assert result["shifted"] > 0.2
    assert record.call_args_list == [
        call("test", "stable", 0.0, False),
        call("test", "shifted", result["shifted"], True),
    ]
    stale.assert_called_once_with("test")


def test_feature_selection_excludes_shift(samples, storage):
    assert detector.detect_drift(*samples, features=["stable"]) == {}
    storage[0].assert_called_once_with("ensemble", "stable", 0.0, False)
    storage[1].assert_not_called()


def test_multiple_shifted_features_mark_model_stale_once(samples, storage):
    reference, current = samples
    reference = reference.assign(another=reference["shifted"])
    current = current.assign(another=current["shifted"])
    result = detector.detect_drift(reference, current, features=["shifted", "another"])
    assert set(result) == {"shifted", "another"}
    assert storage[0].call_count == 2
    storage[1].assert_called_once_with("ensemble")


def test_reference_without_features_records_nothing(storage):
    assert detector.detect_drift_from_reference({}, pd.DataFrame({"x": range(20)})) == {}
    storage[0].assert_not_called()
    storage[1].assert_not_called()


def test_reference_coerces_values_and_records_both_models(monkeypatch, storage):
    psi = Mock(return_value=0.5)
    monkeypatch.setattr("lsadra.detection.model_lifecycle.psi_against_reference", psi)
    current = pd.DataFrame({"x": [*range(12), "not numeric", None]})
    reference = {"features": {"x": {"quantiles": [0, 1]}, "missing": {}}}
    assert detector.detect_drift_from_reference(reference, current) == {"x": 0.5}
    assert psi.call_count == 1
    np.testing.assert_array_equal(psi.call_args.args[1], np.arange(12, dtype=float))
    assert storage[0].call_args_list == [
        call("ensemble", "x", 0.5, True),
        call("autoencoder", "x", 0.5, True),
    ]
    assert storage[1].call_args_list == [call("ensemble"), call("autoencoder")]


def test_reference_at_threshold_records_without_marking_stale(monkeypatch, storage):
    monkeypatch.setattr(
        "lsadra.detection.model_lifecycle.psi_against_reference", Mock(return_value=0.2)
    )
    reference = {"features": {"x": {}}}
    assert (
        detector.detect_drift_from_reference(
            reference, pd.DataFrame({"x": range(12)}), threshold=0.2
        )
        == {}
    )
    assert storage[0].call_args_list == [
        call("ensemble", "x", 0.2, False),
        call("autoencoder", "x", 0.2, False),
    ]
    storage[1].assert_not_called()
