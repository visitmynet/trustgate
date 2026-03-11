"""Unit tests for the ML feature extraction pipeline."""

import pytest
import numpy as np
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent.parent))

from src.features import (
    BehavioralSignals, SessionMeta, extract_features,
    extract_features_batch, FEATURE_NAMES,
)


def human_signals() -> BehavioralSignals:
    return BehavioralSignals(
        scroll_entropy_bits=3.8, mouse_jerk_mean=400,
        mouse_accel_variance=8000, keystroke_cv=0.55,
        request_iat_cv=0.7, endpoint_diversity=6,
        dwell_ms=180000, has_solved_pow=False,
    )


def bot_signals() -> BehavioralSignals:
    return BehavioralSignals(
        scroll_entropy_bits=0.0, mouse_jerk_mean=0.0,
        mouse_accel_variance=0.0, keystroke_cv=0.0,
        request_iat_cv=0.0, endpoint_diversity=1,
        dwell_ms=0.0, has_solved_pow=False,
    )


def good_meta() -> SessionMeta:
    return SessionMeta(session_age_sec=1800, reputation_score=0.85)


def new_meta() -> SessionMeta:
    return SessionMeta(session_age_sec=5, reputation_score=0.5)


class TestExtractFeatures:
    def test_output_shape(self):
        f = extract_features(human_signals(), good_meta())
        assert f.shape == (9,), f"Expected (9,), got {f.shape}"

    def test_feature_names_count(self):
        assert len(FEATURE_NAMES) == 9

    def test_all_values_in_0_1(self):
        for signals in [human_signals(), bot_signals()]:
            for meta in [good_meta(), new_meta()]:
                f = extract_features(signals, meta)
                assert np.all(f >= 0.0), "Feature below 0"
                assert np.all(f <= 1.0), "Feature above 1"

    def test_human_higher_than_bot(self):
        """Human features should score higher (more trusted) than bot features."""
        f_human = extract_features(human_signals(), good_meta())
        f_bot = extract_features(bot_signals(), new_meta())
        # At least 6 of 9 features should be higher for human
        assert (f_human > f_bot).sum() >= 6

    def test_solved_pow_increases_feature(self):
        s_no_pow = human_signals()
        s_pow = BehavioralSignals(**{**vars(s_no_pow), "has_solved_pow": True})
        f_no = extract_features(s_no_pow, good_meta())
        f_yes = extract_features(s_pow, good_meta())
        # f_pow_history is index 7
        assert f_yes[7] > f_no[7]

    def test_older_session_higher_age_feature(self):
        f_new = extract_features(human_signals(), SessionMeta(session_age_sec=10, reputation_score=0.7))
        f_old = extract_features(human_signals(), SessionMeta(session_age_sec=3600, reputation_score=0.7))
        # f_session_age is index 6
        assert f_old[6] > f_new[6]


class TestExtractFeaturesBatch:
    def test_batch_shape(self):
        signals = [human_signals(), bot_signals()]
        metas = [good_meta(), new_meta()]
        X = extract_features_batch(signals, metas)
        assert X.shape == (2, 9)

    def test_batch_matches_individual(self):
        signals = [human_signals(), bot_signals()]
        metas = [good_meta(), new_meta()]
        X_batch = extract_features_batch(signals, metas)
        for i, (s, m) in enumerate(zip(signals, metas)):
            f_individual = extract_features(s, m)
            np.testing.assert_array_almost_equal(X_batch[i], f_individual)

    def test_dtype_is_float32(self):
        X = extract_features_batch([human_signals()], [good_meta()])
        assert X.dtype == np.float32


class TestSyntheticData:
    def test_generate_balanced(self):
        from src.model import generate_synthetic_data
        X, y = generate_synthetic_data(n_per_class=100)
        assert len(y) > 0
        assert X.shape[1] == 9
        assert set(y.tolist()).issubset({0, 1})
        # Should have both classes
        assert y.sum() > 0 and (y == 0).sum() > 0
