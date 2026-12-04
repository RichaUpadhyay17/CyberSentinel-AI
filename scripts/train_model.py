"""Train Isolation Forest offline using the generated synthetic baseline."""

from hashlib import sha256
from pathlib import Path
import tempfile

import joblib
import sklearn
from sklearn.ensemble import IsolationForest

from scripts.generate_baseline import DEFAULT_OUTPUT, SEED, generate_baseline
from sentinel.detection import FEATURES, MODEL_WINDOW_MINUTES, model_features
from sentinel.ingest import parse_csv


MODEL_PATH = DEFAULT_OUTPUT.with_name("isolation_forest.joblib")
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


if __name__ == "__main__":
    # Regenerate the controlled source. This command never trains from a web upload.
    generate_baseline(DEFAULT_OUTPUT)
    trained = train_model(DEFAULT_OUTPUT, MODEL_PATH)
    print(f"Trained {trained['version']} on {trained['training_rows']} synthetic demonstration records.")
    print(f"Saved model to {MODEL_PATH}")
