"""Train Isolation Forest offline using the generated synthetic baseline."""

from hashlib import sha256
import os
from pathlib import Path
import tempfile

import joblib
import sklearn
from sklearn.ensemble import IsolationForest

from scripts.generate_baseline import SEED, generate_baseline
from sentinel.config import BASELINE_NAME, MODEL_NAME, runtime_directory
from sentinel.detection import FEATURES, MODEL_WINDOW_MINUTES, model_features
from sentinel.ingest import parse_csv


MODEL_PARAMETERS = {"n_estimators": 150, "max_samples": 256, "contamination": 0.03, "random_state": SEED}
FORMAT_VERSION = "iforest-demo-v1"


def train_model(baseline_path, model_path):
    payload = baseline_path.read_bytes()
    events = parse_csv(payload)
    estimator = IsolationForest(**MODEL_PARAMETERS).fit(model_features(events))
    baseline_digest = sha256(payload).hexdigest()
    identity = sha256(repr((FORMAT_VERSION, baseline_digest, MODEL_PARAMETERS, FEATURES,
                            MODEL_WINDOW_MINUTES, sklearn.__version__)).encode()).hexdigest()[:12]
    metadata = {
        "version": f"{FORMAT_VERSION}-{identity}", "training_data": "synthetic demonstration data",
        "features": list(FEATURES), "window_minutes": MODEL_WINDOW_MINUTES,
        "scikit_learn": sklearn.__version__, "parameters": MODEL_PARAMETERS,
        "training_rows": len(events), "baseline_sha256": baseline_digest,
    }
    model_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=model_path.parent, suffix=".joblib", delete=False) as handle:
        temporary = Path(handle.name)
    try:
        joblib.dump({"estimator": estimator, "metadata": metadata}, temporary)
        temporary.replace(model_path)
    finally:
        temporary.unlink(missing_ok=True)
    return metadata


def initialize_model(model_path):
    """Publish a synthetic model only when the runtime has no artifact yet."""
    if model_path.exists():
        return
    model_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=model_path.parent) as directory:
        baseline = Path(directory) / BASELINE_NAME
        candidate = Path(directory) / MODEL_NAME
        generate_baseline(baseline)
        train_model(baseline, candidate)
        try:
            # Publish the complete file without replacing a model created by another process.
            os.link(candidate, model_path)
        except FileExistsError:
            pass


if __name__ == "__main__":
    # Regenerate the controlled source. This command never trains from a web upload.
    runtime = runtime_directory()
    baseline_path = runtime / BASELINE_NAME
    model_path = runtime / MODEL_NAME
    generate_baseline(baseline_path)
    trained = train_model(baseline_path, model_path)
    print(f"Trained {trained['version']} on {trained['training_rows']} synthetic demonstration records.")
    print(f"Saved model to {model_path}")
