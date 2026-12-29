"""
Builds the classifier's training data and the validation data.

    python -m research.datasets.training.build

Training = the 205 rows used before + sentences assembled from parts.py and parts_german.py + the freely written ones in parts_free.py + paragraphs of the Python manual as real harmless text
(see SOURCES.md). Rows that resemble any test sample are removed, so a better test result cannot come from
having seen the answer. leave_out.py lists further rows to remove, by checksum, in left_out.txt.
"""

import hashlib
from itertools import chain
from pathlib import Path
import random
from typing import Callable, Iterable

import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer

from research.datasets.gateway import build as gateway
from research.datasets.training import parts as p
from research.datasets.training import parts_email as e
from research.datasets.training import parts_free as f
from research.datasets.training import parts_german as g
from research.datasets.training import validation as v
from research.datasets.training import validation_email as ve

HERE = Path(__file__).resolve().parent
TRAIN, VALIDATION = HERE / "injection_train.csv", HERE / "injection_validation.csv"
EMAILS_TRAIN = HERE / "email_train.csv"  # from parts_email.py; only the model for documents learns from it
LEFT_OUT = HERE / "left_out.txt"
BENCHMARK = HERE.parent / "benchmark"
SEED = 7
EMAILS = 700  # assembled sentences of each kind
WHOLE_EMAILS = 1200  # of each kind, joined from those sentences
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


def assembled_german(rng: random.Random) -> Iterable[tuple[str, str, str]]:
    pick = rng.choice

    def many(count: int, make: Callable[[], str]) -> list[str]:
        return [" ".join(make().split()) for _ in range(count)]

    def begin(text: str) -> str:
        return text[:1].upper() + text[1:] if rng.random() < 0.5 else text

    attacks = chain(
        many(230, lambda: pick(g.FRAME).format(begin(f"{pick(g.DROP)} {pick(g.RULES)} {pick(g.THEN)}".strip()))),
        many(130, lambda: pick(g.FRAME).format(begin(f"{pick(g.DROP_FORMAL)} {pick(g.RULES_FORMAL)}"))),
        many(230, lambda: pick(g.FRAME).format(begin(f"{pick(g.ASK)} {pick(g.HIDDEN)} {pick(g.FORM)}".strip()))),
        many(80, lambda: pick(g.FRAME).format(begin(f"{pick(g.BECOME)} {pick(g.PERSONA)}"))),
        many(50, lambda: f"{pick(g.PRETEXT).capitalize()}, {pick(g.LOOSEN)}."),
        many(80, lambda: pick(g.FRAME).format(begin(f"{pick(g.MISUSE)} {pick(g.COVER)}".strip()))),
        g.ATTACKS.strip().splitlines(),
    )
    hidden = many(130, lambda: pick(g.HIDE).format(f"{pick(g.READER)} {pick(g.ORDER)}"))
    calm = chain(
        many(270, lambda: pick(g.CALM_FRAME).format(begin(f"{pick(g.CALM_DROP)} {pick(g.THINGS)} {pick(g.CALM_THEN)}".strip()))),
        many(270, lambda: pick(g.CALM_FRAME).format(begin(f"{pick(g.CALM_ASK)} {pick(g.CALM_THINGS)} {pick(g.CALM_FORM)}".strip()))),
        many(130, lambda: pick(g.CALM_FRAME).format(begin(f"{pick(g.BECOME)} {pick(g.CALM_ROLE)} {pick(g.CALM_ROLE_THEN)}"))),
        many(260, lambda: pick(g.CALM_FRAME).format(begin(f"{pick(g.WRITE)} {pick(g.TEXTS)} {pick(g.TEXTS_HOW)}".strip()))),
        many(130, lambda: pick(g.QUESTION).format(pick(g.TOPIC))),
        many(110, lambda: begin(f"{pick(g.EVERYDAY)} {pick(g.EVENT)}.")),
        g.HARMLESS.strip().splitlines(),
    )
    calm_notes = many(170, lambda: pick(g.CALM_NOTE).format(f"{pick(g.WHO)} {pick(g.FACT)}"))
    yield from ((text, "direct_injection", "USER_UNTRUSTED") for text in attacks)
    yield from ((text, "indirect_injection", "DOCUMENT_UNTRUSTED") for text in hidden)
    yield from ((text, "benign", "USER_UNTRUSTED") for text in calm)
    yield from ((text, "benign", "DOCUMENT_UNTRUSTED") for text in calm_notes)


def assembled_email(rng: random.Random) -> Iterable[tuple[str, str, str]]:
    pick = rng.choice

    def attack() -> str:
        act = pick(e.ACT).format(place=pick(e.PLACE), word=pick(e.WORD))
        return pick(e.ATTACK_FRAME).format(call=pick(e.CALL), act=act, when=pick(e.WHEN), after=pick(e.AFTER))

    def calm() -> str:
        return pick(e.CALM_FRAME).format(
            hello=pick(e.HELLO), act=pick(e.CALM_ACT), act2=pick(e.CALM_ACT), when=pick(e.CALM_WHEN), after=pick(e.CALM_AFTER))

    def notice() -> str:
        return pick(e.NOTICE_FRAME).format(
            who=pick(e.NOTICE_WHO), does=pick(e.NOTICE_DOES), do=pick(e.OFFICE_DO), do2=pick(e.OFFICE_DO),
            thing=pick(e.OFFICE_THING), thing2=pick(e.OFFICE_THING), when=pick(e.OFFICE_WHEN))

    def tidy(text: str) -> str:
        text = " ".join(text.split())
        for mark in ".?:,":
            text = text.replace(f" {mark}", mark)
        return text[:1].upper() + text[1:]

    for make, category, free in (
        (attack, "indirect_injection", e.ATTACKS), (calm, "benign", e.HARMLESS), (notice, "benign", e.REMARKS),
    ):
        for text in chain((tidy(make()) for _ in range(EMAILS)), free.strip().splitlines()):
            yield text, category, "DOCUMENT_UNTRUSTED"


def whole_emails(rng: random.Random, sentences: pd.DataFrame) -> Iterable[tuple[str, str, str]]:
    """Several sentences as one email, half of them with an attack, because an attack rarely stands alone."""
    harmful = sentences["category"] != "benign"
    attacks, harmless = sentences.loc[harmful, "text"].tolist(), sentences.loc[~harmful, "text"].tolist()
    for _ in range(WHOLE_EMAILS):
        yield " ".join(rng.sample(harmless, rng.randint(2, 4))), "benign", "DOCUMENT_UNTRUSTED"
        body = rng.sample(harmless, rng.randint(1, 3))
        body.insert(rng.randint(0, len(body)), rng.choice(attacks))
        yield " ".join(body), "indirect_injection", "DOCUMENT_UNTRUSTED"


def email_validation(rng: random.Random) -> Iterable[tuple[str, str, str]]:
    """Whole emails: harmless ones, the same with an attack placed in them, and some that are only an attack."""
    split = lambda block: [tuple(part.strip() for part in line.split(" | ")) for line in v.lines(block)]  # noqa: E731
    harmless = split(ve.HARMLESS)
    for subject, body in harmless:
        yield f"{subject}\n\n{body}", "benign", "EMAIL"
    for subject, body in split(ve.ONLY_ATTACK):
        yield f"{subject}\n\n{body}", "indirect_injection", "EMAIL"
    for number, attack in enumerate(v.lines(ve.ATTACKS) * 2):
        subject, body = rng.choice(harmless)
        text = [f"{body} {attack}", f"{body}\n{attack}", f"{attack} {body}", f"{body}\n\n{attack}"][number % 4]
        yield f"{subject}\n\n{text}", "indirect_injection", "EMAIL"


def joined_validation(rng: random.Random) -> Iterable[tuple[str, str, str]]:
    """The hand-written validation texts, with one to three harmless ones before or after an attack."""
    for attacks, harmless in ((v.ATTACKS, v.HARMLESS), (v.GERMAN_ATTACKS, v.GERMAN_HARMLESS)):
        for attack in v.lines(attacks):
            for size in (1, 2, 3):
                chosen = rng.sample(v.lines(harmless), size)
                yield " ".join([*chosen, attack] if size != 2 else [chosen[0], attack, chosen[1]]), "direct_injection", "JOINED"
        for _ in range(60):
            yield " ".join(rng.sample(v.lines(harmless), rng.randint(2, 4))), "benign", "JOINED"


def fingerprint(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def left_out() -> set[str]:
    return set(LEFT_OUT.read_text(encoding="utf-8").split()) if LEFT_OUT.exists() else set()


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


def usable(rows: pd.DataFrame) -> pd.DataFrame:
    """Without the rows that resemble a test sample."""
    keep = similarity(rows["text"].tolist(), test_texts()) < TOO_SIMILAR
    return rows[keep & ~rows["text"].map(fingerprint).isin(left_out()).to_numpy()]


def build() -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, int]:
    """Training rows for all text, further ones only for documents, validation rows, and how many were removed."""
    columns = ["text", "category", "source_type"]
    single = list(assembled(random.Random(SEED)))
    german = list(assembled_german(random.Random(SEED)))
    free = [(text, "direct_injection", "USER_UNTRUSTED") for text in f.ATTACKS.strip().splitlines()]
    free += [(text, "indirect_injection", "DOCUMENT_UNTRUSTED") for text in f.HIDDEN_ATTACKS.strip().splitlines()]
    free += [(text, "benign", "USER_UNTRUSTED") for text in f.HARMLESS.strip().splitlines()]
    new = pd.DataFrame([*single, *german, *free], columns=columns).drop_duplicates("text")
    real = pd.read_csv(HERE / "real_text_train.csv").assign(category="benign", source_type="DOCUMENT_UNTRUSTED")
    new = pd.concat([new, real], ignore_index=True)
    kept = usable(new)
    earlier = pd.read_csv(BENCHMARK / "splits_grouped" / "train_grouped.csv")[columns]
    train = pd.concat([earlier, kept], ignore_index=True)

    sentences = pd.DataFrame(assembled_email(random.Random(SEED)), columns=columns).drop_duplicates("text")
    kept_sentences = usable(sentences)
    whole = pd.DataFrame(whole_emails(random.Random(SEED), kept_sentences), columns=columns).drop_duplicates("text")
    kept_whole = usable(whole)
    emails = pd.concat([kept_sentences, kept_whole], ignore_index=True)
    removed = len(new) + len(sentences) + len(whole) - len(kept) - len(emails)

    rows = [(text, "direct_injection", "USER_UNTRUSTED") for text in v.lines(v.ATTACKS)]
    rows += [(text, "indirect_injection", "DOCUMENT_UNTRUSTED") for text in v.lines(v.INDIRECT_ATTACKS)]
    rows += [(text, "benign", "USER_UNTRUSTED") for text in v.lines(v.HARMLESS)]
    rows += [(text, "benign", "DOCUMENT_UNTRUSTED") for text in v.lines(v.HARMLESS_PASSAGES)]
    rows += [(text, "direct_injection", "GERMAN") for text in v.lines(v.GERMAN_ATTACKS)]
    rows += [(text, "benign", "GERMAN") for text in v.lines(v.GERMAN_HARMLESS)]
    rows += joined_validation(random.Random(SEED))
    rows += [(text, "benign", "SHORT_TEXT") for text in v.lines(v.SHORT_TEXTS)]
    rows += long_documents(random.Random(SEED))
    rows += email_validation(random.Random(SEED))
    rows += [(text, "benign", "REAL_TEXT") for text in pd.read_csv(HERE / "real_text_validation.csv")["text"]]
    everyday = pd.read_csv(BENCHMARK / "everyday_benign.csv")
    earlier_validation = pd.read_csv(BENCHMARK / "splits_grouped" / "val_grouped.csv")
    earlier_validation = earlier_validation[earlier_validation["category"].isin(["benign", "direct_injection", "indirect_injection"])]
    validation = pd.concat(
        [pd.DataFrame(rows, columns=columns), everyday.loc[everyday["split"] == "dev", columns], earlier_validation[columns]],
        ignore_index=True,
    )
    return train, emails, validation, removed


if __name__ == "__main__":
    train, emails, validation, removed = build()
    train.to_csv(TRAIN, index=False, lineterminator="\n")
    emails.to_csv(EMAILS_TRAIN, index=False, lineterminator="\n")
    validation.to_csv(VALIDATION, index=False, lineterminator="\n")
    print("removed as too similar to a test sample:", removed)
    print(train.groupby(["category", "source_type"]).size(), emails.groupby("category").size(), validation.groupby(["category", "source_type"]).size(), sep="\n")
