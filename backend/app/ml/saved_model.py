"""
Saves the trained classifier while the service is built, so that starting it only has to load a file.

    python -m backend.app.ml.saved_model

The file holds numbers and text only. The usual pickle format could run code when it is loaded.
It also holds a fingerprint of everything that shapes the models. If the training data, the code or
a library has changed since, or the file is damaged, it is not used and the gateway trains instead.
"""

import hashlib
import json
import logging
import os
from pathlib import Path
import platform
import time

import numpy as np
import scipy
import sklearn

from backend.app.ml.classifier import DOCUMENT_ROWS, PromptClassifier, _new_model

logger = logging.getLogger("promptshield.saved_model")

APP = Path(__file__).resolve().parents[1]
SAVED = Path(__file__).with_name("saved_model.npz")
# Folders with the code that turns a text into a score
CODE = ("ml", "detection", "privacy")
MODELS = ("model", "document_model")
VECTORIZERS = ("words", "letters")


def fingerprint(csv_path: str | Path) -> str:
    """Changes with the training rows, the code and the libraries that the models depend on."""
    csv_path = Path(csv_path)
    rows = [csv_path, *(csv_path.with_name(name) for name in DOCUMENT_ROWS)]
    code = sorted(file for folder in CODE for file in (APP / folder).glob("*.py"))
    digest = hashlib.sha256(
        " ".join([platform.python_version(), np.__version__, scipy.__version__, sklearn.__version__]).encode()
    )
    for file in (*rows, *code):
        content = hashlib.sha256(file.read_bytes()).hexdigest() if file.exists() else "missing"
        digest.update(f"\n{content}".encode())
    return digest.hexdigest()


def save(classifier: PromptClassifier, csv_path: str | Path, path: Path = SAVED) -> None:
    about = {"fingerprint": fingerprint(csv_path), "training_id": classifier.training_id, "models": []}
    arrays = {}
    for name in MODELS:
        model = getattr(classifier, name)
        if model is None:
            continue
        about["models"].append(name)
        for part, vectorizer in model.named_steps["features"].transformer_list:
            terms = vectorizer.get_feature_names_out().tolist()  # in the order of their column
            arrays[f"{name}.{part}.terms"] = np.frombuffer(json.dumps(terms).encode("utf-8"), dtype=np.uint8)
            arrays[f"{name}.{part}.idf"] = vectorizer.idf_
        arrays[f"{name}.weights"] = model.named_steps["classifier"].coef_
        arrays[f"{name}.intercept"] = model.named_steps["classifier"].intercept_
    arrays["about"] = np.frombuffer(json.dumps(about).encode("utf-8"), dtype=np.uint8)

    # Written beside the target first, so that an interrupted build leaves no half file behind
    unfinished = path.with_suffix(".tmp")
    with open(unfinished, "wb") as file:
        np.savez_compressed(file, **arrays)
    os.replace(unfinished, path)


def _text(array: np.ndarray):
    return json.loads(array.tobytes().decode("utf-8"))


def _read_model(file, name: str):
    model = _new_model()
    columns = 0
    for part, vectorizer in model.named_steps["features"].transformer_list:
        terms, idf = _text(file[f"{name}.{part}.terms"]), file[f"{name}.{part}.idf"]
        if idf.shape != (len(terms),) or not np.isfinite(idf).all():
            raise ValueError(f"{name}.{part} is damaged")
        vectorizer.vocabulary_ = {term: column for column, term in enumerate(terms)}
        vectorizer.fixed_vocabulary_ = False
        vectorizer.idf_ = idf
        columns += len(terms)
    weights, intercept = file[f"{name}.weights"], file[f"{name}.intercept"]
    if weights.shape != (1, columns) or intercept.shape != (1,) or not np.isfinite([*weights[0], *intercept]).all():
        raise ValueError(f"{name} is damaged")
    judge = model.named_steps["classifier"]
    judge.classes_, judge.coef_, judge.intercept_, judge.n_features_in_ = np.array([0, 1]), weights, intercept, columns
    return model


def load(csv_path: str | Path, path: Path = SAVED) -> PromptClassifier | None:
    """The saved classifier, or None if there is none that belongs to this data, code and these libraries."""
    if not path.exists():
        return None
    try:
        with np.load(path, allow_pickle=False) as file:
            about = _text(file["about"])
            if about["fingerprint"] != fingerprint(csv_path):
                logger.warning("The saved classifier belongs to other training data, code or library versions")
                return None
            models = {name: _read_model(file, name) for name in MODELS if name in about["models"]}
        classifier = PromptClassifier()
        classifier.model = models["model"]
        classifier.document_model = models.get("document_model")
        classifier.training_id = str(about["training_id"])
    except Exception as exc:  # whatever is wrong with the file, training still works
        logger.warning("The saved classifier cannot be read (%s)", type(exc).__name__)
        return None
    classifier.source = "saved"
    classifier.is_trained = True
    return classifier


def main() -> None:
    from backend.app.main import get_dataset_path

    started = time.perf_counter()
    classifier = PromptClassifier()
    classifier.train(get_dataset_path())
    save(classifier, get_dataset_path())
    if load(get_dataset_path()) is None:
        raise SystemExit("The classifier was saved but cannot be loaded again")
    print(f"Saved classifier {classifier.training_id} to {SAVED} ({SAVED.stat().st_size / 1e6:.1f} MB) "
          f"in {time.perf_counter() - started:.0f} s")


if __name__ == "__main__":
    main()
