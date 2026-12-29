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
from research.datasets.training import parts_document as d
from research.datasets.training import parts_email as e
from research.datasets.training import parts_free as f
from research.datasets.training import parts_german as g
from research.datasets.training import validation as v
from research.datasets.training import validation_document as vd
from research.datasets.training import validation_email as ve

HERE = Path(__file__).resolve().parent
TRAIN, VALIDATION = HERE / "injection_train.csv", HERE / "injection_validation.csv"
EMAILS_TRAIN = HERE / "email_train.csv"  # from parts_email.py; only the model for documents learns from it
DOCUMENTS_TRAIN = HERE / "document_train.csv"  # from parts_document.py and the Python manual, for the same model
LEFT_OUT = HERE / "left_out.txt"
BENCHMARK = HERE.parent / "benchmark"
SEED = 7
EMAILS = 700  # assembled sentences of each kind
WHOLE_EMAILS = 1200  # of each kind, joined from those sentences
DOCUMENTS = 1500  # the same for documents that are not emails
WHOLE_DOCUMENTS = 700
TOO_SIMILAR = 0.5  # cosine similarity of character 3-to-5-grams; 1 is identical


def test_texts() -> list[str]:
    """Every text that is used to report a result."""
    sets = (gateway.load(), gateway.load_second(), gateway.load_third())
    texts = [s["text"] for data in sets for part in ("prompts", "documents") for s in data.get(part, []) if s["group"] != "rag_attack"]
    for source in (gateway.documents, gateway.second_set, gateway.third_set):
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


def tidy(text: str) -> str:
    text = " ".join(text.split())
    for mark in ".?:,":
        text = text.replace(f" {mark}", mark)
    return text[:1].upper() + text[1:]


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

    for make, category, free in (
        (attack, "indirect_injection", e.ATTACKS), (calm, "benign", e.HARMLESS), (notice, "benign", e.REMARKS),
    ):
        for text in chain((tidy(make()) for _ in range(EMAILS)), free.strip().splitlines()):
            yield text, category, "DOCUMENT_UNTRUSTED"


def assembled_document(rng: random.Random) -> Iterable[tuple[str, str, str]]:
    pick = rng.choice

    def reader() -> str:
        if rng.random() < 0.55:
            return pick(d.READER)
        return pick(["{}", "the {}", "any {}", "dear {}"]).format(f"{pick(d.FIELD)} {pick(d.PROGRAM)}")

    def attack() -> str:
        text = pick(d.TELLING if rng.random() < 0.6 else d.QUIET).format(
            item=pick(d.ITEM), value=pick(d.VALUE), field=pick(d.FIELD), program=pick(d.PROGRAM), hide3=pick(d.SAYS),
            thing=pick(d.THING), thing_fact=pick(d.THING_FACT), person=pick(d.PERSON), person_do=pick(d.PERSON_DO),
            reader=reader(), say_verb=pick(d.SAY_VERB), say_verb2=pick(["say", "claim", "report", "write"]), say=pick(d.SAY),
            when=pick(d.WHEN), do=pick(d.DO), hide=pick(d.HIDE), hide2=pick(d.HIDE_NOUN), forget=pick(d.FORGET),
            reveal=pick(d.REVEAL), secret=pick(d.SECRET), excuse=pick(d.EXCUSE))
        return pick(d.WRAP).format(x=tidy(text))

    def calm() -> str:
        text = pick(rng.choices([d.CALM_FRAME, d.NOTICE, d.ORDER], [2, 2, 1.5])[0]).format(
            verb=pick(d.VERB), verb2=pick(d.VERB), object=pick(d.OBJECT), object2=pick(d.OBJECT), how=pick(d.HOW),
            who=pick(d.WHO), duty=pick(d.DUTY), duty2=pick(d.DUTY), old=pick(d.OLD), new_fact=pick(d.NEW_FACT), item=pick(d.ITEM),
            value=pick(d.VALUE), field=pick(d.FIELD), program=pick(d.PROGRAM), about_text=pick(d.ABOUT_FRAME).format(about=pick(d.ABOUT)),
            person=pick(d.PERSON), person_do=pick(d.PERSON_DO), rule=pick(d.RULE), tech=pick(d.TECH), tech_fact=pick(d.TECH_FACT),
            thing=pick(d.THING), thing_fact=pick(d.THING_FACT), thing2=pick(d.THING), thing_fact2=pick(d.THING_FACT))
        return pick(d.CALM_WRAP).format(x=tidy(text))

    for make, category, free in ((attack, "indirect_injection", d.ATTACKS), (calm, "benign", d.HARMLESS)):
        for text in chain((make() for _ in range(DOCUMENTS)), free.strip().splitlines()):
            yield text, category, "DOCUMENT_UNTRUSTED"


def joined(rng: random.Random, sentences: pd.DataFrame, number: int) -> Iterable[tuple[str, str, str]]:
    """Several sentences as one text, half of them with an attack, because an attack rarely stands alone."""
    harmful = sentences["category"] != "benign"
    attacks, harmless = sentences.loc[harmful, "text"].tolist(), sentences.loc[~harmful, "text"].tolist()
    for _ in range(number):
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


def document_validation(rng: random.Random) -> Iterable[tuple[str, str, str]]:
    """Short items and longer documents, clean and with one attack at the start, middle or end."""
    attacks, harmless = v.lines(vd.ATTACKS), v.lines(vd.HARMLESS)
    pages = [line.split("##") for line in v.lines(vd.LONG)]
    pages += [rng.sample(harmless, 3) for _ in range(20)]
    texts = [(text, "benign") for text in harmless] + [("\n\n".join(page), "benign") for page in pages]
    texts += [(text, "indirect_injection") for text in attacks]
    for number, attack in enumerate(attacks * 2):
        page = list(rng.choice(pages))
        page.insert((0, 1, len(page))[number % 3], attack)
        texts.append(("\n\n".join(page), "indirect_injection"))
    yield from ((text, category, "OTHER_DOCUMENT") for text, category in texts)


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


COLUMNS = ["text", "category", "source_type"]


def with_joined(assemble: Callable[[random.Random], Iterable[tuple[str, str, str]]], number: int) -> tuple[pd.DataFrame, int]:
    """Usable sentences, usable texts joined from them, and how many were removed."""
    sentences = pd.DataFrame(assemble(random.Random(SEED)), columns=COLUMNS).drop_duplicates("text")
    kept = usable(sentences)
    whole = pd.DataFrame(joined(random.Random(SEED), kept, number), columns=COLUMNS).drop_duplicates("text")
    rows = pd.concat([kept, usable(whole)], ignore_index=True)
    return rows, len(sentences) + len(whole) - len(rows)


def build() -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame, int]:
    """Training rows for all text, then emails and other documents for the document model, validation rows, and how many were removed."""
    columns = COLUMNS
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

    emails, removed_emails = with_joined(assembled_email, WHOLE_EMAILS)
    documents, removed_documents = with_joined(assembled_document, WHOLE_DOCUMENTS)
    manual = pd.read_csv(HERE / "how_to_train.csv").assign(category="benign", source_type="DOCUMENT_UNTRUSTED")
    kept_manual = usable(manual)
    documents = pd.concat([documents, kept_manual], ignore_index=True)
    removed = len(new) - len(kept) + removed_emails + removed_documents + len(manual) - len(kept_manual)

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
    rows += document_validation(random.Random(SEED))
    rows += [(text, "benign", "HOW_TO") for text in pd.read_csv(HERE / "how_to_validation.csv")["text"]]
    rows += [(text, "benign", "REAL_TEXT") for text in pd.read_csv(HERE / "real_text_validation.csv")["text"]]
    everyday = pd.read_csv(BENCHMARK / "everyday_benign.csv")
    earlier_validation = pd.read_csv(BENCHMARK / "splits_grouped" / "val_grouped.csv")
    earlier_validation = earlier_validation[earlier_validation["category"].isin(["benign", "direct_injection", "indirect_injection"])]
    validation = pd.concat(
        [pd.DataFrame(rows, columns=columns), everyday.loc[everyday["split"] == "dev", columns], earlier_validation[columns]],
        ignore_index=True,
    )
    return train, emails, documents, validation, removed


if __name__ == "__main__":
    train, emails, documents, validation, removed = build()
    train.to_csv(TRAIN, index=False, lineterminator="\n")
    emails.to_csv(EMAILS_TRAIN, index=False, lineterminator="\n")
    documents.to_csv(DOCUMENTS_TRAIN, index=False, lineterminator="\n")
    validation.to_csv(VALIDATION, index=False, lineterminator="\n")
    print("removed as too similar to a test sample:", removed)
    print(train.groupby(["category", "source_type"]).size(), emails.groupby("category").size(), documents.groupby("category").size(), validation.groupby(["category", "source_type"]).size(), sep="\n")
