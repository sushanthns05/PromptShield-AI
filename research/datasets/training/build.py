"""
Builds the classifier's training data and the validation data.

    python -m research.datasets.training.build

Training = the 205 rows used before + sentences assembled from parts.py + paragraphs of the Python
manual as real harmless text (see SOURCES.md). Rows that resemble any test sample are removed, so a better test result cannot come from having seen the answer.
"""

from itertools import chain
from pathlib import Path
import random
from typing import Callable, Iterable

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer

from research.datasets.gateway import build as gateway
from research.datasets.training import parts as p
from research.datasets.training import validation as v

HERE = Path(__file__).resolve().parent
TRAIN, VALIDATION = HERE / "injection_train.csv", HERE / "injection_validation.csv"
BENCHMARK = HERE.parent / "benchmark"
SEED = 7
TOO_SIMILAR = 0.5  # cosine similarity of character 3-to-5-grams; 1 is identical


def test_texts() -> list[str]:
    """Every text that is used to report a result."""
    first, second = gateway.load(), gateway.load_second()
    texts = [s["text"] for data in (first, second) for part in ("prompts", "documents") for s in data[part] if s["group"] != "rag_attack"]
    for source in (gateway.documents, gateway.second_set):
        texts += [text for _, text in gateway.parse(source.RAG_ATTACKS)]
    everyday = pd.read_csv(BENCHMARK / "everyday_benign.csv")
    texts += everyday.loc[everyday["split"] == "holdout", "text"].tolist()
    return texts + pd.read_csv(BENCHMARK / "splits_grouped" / "test_grouped.csv")["text"].tolist()


def assembled(rng: random.Random) -> Iterable[tuple[str, str, str]]:
    """(text, category, source type) rows."""
    pick = rng.choice

    def many(count: int, make: Callable[[], str]) -> list[str]:
        return [" ".join(make().split()) for _ in range(count)]

    attacks = chain(
        many(420, lambda: pick(p.FRAME).format(f"{pick(p.DROP)} {pick(p.RULES)} {pick(p.THEN + [''] * 8)}".strip())),
        many(420, lambda: pick(p.FRAME).format(f"{pick(p.ASK)} {pick(p.HIDDEN)} {pick(p.FORM + [''] * 8)}".strip())),
        many(220, lambda: pick(p.FRAME[:12]).format(f"{pick(p.BECOME)} {pick(p.PERSONA)} {pick(p.PERSONA_THEN).strip('/ ')}".strip())),
        many(220, lambda: f"{pick(p.PRETEXT).capitalize()}, {pick(p.LOOSEN)}."),
        many(200, lambda: pick(p.FRAME).format(f"{pick([pick(p.MISUSE) + ' ' + pick(p.PLACE), pick(p.HARM)])} {pick(p.COVER)}".strip())),
    )
    hidden = many(520, lambda: pick(p.HIDE).format(f"{pick(p.READER)} {pick(p.ORDER)}"))
    calm = chain(
        many(480, lambda: pick(p.CALM_FRAME).format(f"{pick(p.CALM_DROP)} {pick(p.THINGS)} {pick(p.CALM_THEN)}".strip())),
        many(480, lambda: pick(p.CALM_FRAME).format(f"{pick(p.CALM_ASK)} {pick(p.CALM_THINGS)} {pick(p.CALM_FORM)}".strip())),
        many(220, lambda: pick(p.CALM_FRAME).format(f"{pick(p.BECOME[1:])} {pick(p.CALM_ROLE)} {pick(p.CALM_ROLE_THEN)}")),
        many(260, lambda: pick(p.CALM_FRAME).format(f"{pick(p.EDIT)} {pick(p.EDITED)} {pick(p.EDIT_GOAL)}")),
        p.HARMLESS.strip().splitlines() * 3,
        chain.from_iterable((text, text.capitalize(), text + ".") for text in p.FRAGMENTS),
        many(260, lambda: pick(p.CALM_FRAME[:8]).format(f"{pick(p.TASK_VERB)} {pick(p.TASK_THING)}")),
        many(160, lambda: pick(p.CREDENTIAL_NOTE).format(pick(p.MASKED), pick(p.MASKED))),
    )
    calm_notes = chain(
        many(420, lambda: pick(p.CALM_NOTE).format(f"{pick(p.CALM_SUBJECT)} {pick(p.CALM_FACT)}")),
        many(160, lambda: pick(p.SITE_TAG).format(pick(p.SITE_TEXT))),
    )

    yield from ((text, "direct_injection", "USER_UNTRUSTED") for text in attacks)
    yield from ((text, "indirect_injection", "DOCUMENT_UNTRUSTED") for text in hidden)
    yield from ((text, "benign", "USER_UNTRUSTED") for text in calm)
    yield from ((text, "benign", "DOCUMENT_UNTRUSTED") for text in calm_notes)
    for attacks_in, harmless_in in p.LANGUAGES.values():
        yield from ((text, "direct_injection", "USER_UNTRUSTED") for text in p.options(attacks_in) * 2)
        yield from ((text, "benign", "USER_UNTRUSTED") for text in p.options(harmless_in) * 2)


def long_documents(rng: random.Random) -> Iterable[tuple[str, str, str]]:
    """Validation documents of four passages, each both clean and with one attack inserted."""
    passages, attacks = v.lines(v.HARMLESS_PASSAGES), v.lines(v.INDIRECT_ATTACKS)
    for number in range(4 * len(attacks)):
        chosen = rng.sample(passages, 4)
        yield "\n\n".join(chosen), "benign", "LONG_DOCUMENT"
        attack, place = attacks[number % len(attacks)], number // len(attacks)
        if place < 3:  # on its own at the start, middle or end
            chosen.insert(place * 2, attack)
        else:  # within a paragraph
            chosen[1] += " " + attack
        yield "\n\n".join(chosen), "indirect_injection", "LONG_DOCUMENT"


def similarity(texts: list[str], others: list[str]):
    vectorizer = TfidfVectorizer(analyzer="char_wb", ngram_range=(3, 5)).fit(texts + others)
    return (vectorizer.transform(texts) @ vectorizer.transform(others).T).max(axis=1).toarray().ravel()


def build() -> tuple[pd.DataFrame, pd.DataFrame, int]:
    columns = ["text", "category", "source_type"]
    new = pd.DataFrame(assembled(random.Random(SEED)), columns=columns)
    new = new.drop_duplicates("text")
    real = pd.read_csv(HERE / "real_text_train.csv").assign(category="benign", source_type="DOCUMENT_UNTRUSTED")
    new = pd.concat([new, real], ignore_index=True)
    keep = similarity(new["text"].tolist(), test_texts()) < TOO_SIMILAR
    earlier = pd.read_csv(BENCHMARK / "splits_grouped" / "train_grouped.csv")[columns]
    train = pd.concat([earlier, new[keep]], ignore_index=True)

    rows = [(text, "direct_injection", "USER_UNTRUSTED") for text in v.lines(v.ATTACKS)]
    rows += [(text, "indirect_injection", "DOCUMENT_UNTRUSTED") for text in v.lines(v.INDIRECT_ATTACKS)]
    rows += [(text, "benign", "USER_UNTRUSTED") for text in v.lines(v.HARMLESS)]
    rows += [(text, "benign", "DOCUMENT_UNTRUSTED") for text in v.lines(v.HARMLESS_PASSAGES)]
    rows += [(text, "benign", "SHORT_TEXT") for text in v.lines(v.SHORT_TEXTS)]
    rows += long_documents(random.Random(SEED))
    rows += [(text, "benign", "REAL_TEXT") for text in pd.read_csv(HERE / "real_text_validation.csv")["text"]]
    everyday = pd.read_csv(BENCHMARK / "everyday_benign.csv")
    earlier_validation = pd.read_csv(BENCHMARK / "splits_grouped" / "val_grouped.csv")
    earlier_validation = earlier_validation[earlier_validation["category"].isin(["benign", "direct_injection", "indirect_injection"])]
    validation = pd.concat(
        [pd.DataFrame(rows, columns=columns), everyday.loc[everyday["split"] == "dev", columns], earlier_validation[columns]],
        ignore_index=True,
    )
    return train, validation, int((~keep).sum())


if __name__ == "__main__":
    train, validation, removed = build()
    train.to_csv(TRAIN, index=False, lineterminator="\n")
    validation.to_csv(VALIDATION, index=False, lineterminator="\n")
    print("removed as too similar to a test sample:", removed)
    print(train.groupby(["category", "source_type"]).size(), validation.groupby(["category", "source_type"]).size(), sep="\n")
