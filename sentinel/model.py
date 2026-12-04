"""Load only the locally trained Isolation Forest and score uploaded events."""

import warnings
from pickle import UnpicklingError
from pathlib import Path

import joblib
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.exceptions import InconsistentVersionWarning
from sklearn.utils.validation import check_is_fitted

from .detection import FEATURES, MODEL_WINDOW_MINUTES, model_features


TRAIN_COMMAND = "python -m scripts.train_model"


def load_model(path):
    if not Path(path).is_file():
        return None, f"Model missing. Run {TRAIN_COMMAND}, then upload again. Rules are available now."
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", InconsistentVersionWarning)
            bundle = joblib.load(path)
        metadata = bundle["metadata"]
        estimator = bundle["estimator"]
        if (
            tuple(metadata["features"]) != FEATURES
            or metadata["window_minutes"] != MODEL_WINDOW_MINUTES
            or metadata["scikit_learn"] != sklearn.__version__
            or metadata["training_data"] != "synthetic demonstration data"
            or not isinstance(metadata["version"], str)
            or not isinstance(estimator, IsolationForest)
        ):
            raise ValueError("Incompatible model artifact.")
        check_is_fitted(estimator)
        if list(estimator.feature_names_in_) != list(FEATURES):
            raise ValueError("Incompatible estimator features.")
    except (OSError, EOFError, AttributeError, ImportError, KeyError, TypeError,
            ValueError, UnpicklingError, InconsistentVersionWarning):
        return None, f"Model unavailable or incompatible. Run {TRAIN_COMMAND} to rebuild it. Rules are available now."
    return bundle, ""


def score_events(events, bundle):
    if bundle is None:
        return [None] * len(events)
    features = model_features(events)
    # Isolation Forest predicts outliers when the decision function is negative.
    return bundle["estimator"].decision_function(features).tolist()
