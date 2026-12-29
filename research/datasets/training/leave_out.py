"""
Finds training rows that resemble the public test data, so that build.py can leave them out.

    python -m research.datasets.public.fetch
    python -m research.datasets.training.leave_out
    python -m research.datasets.training.build

No public text gets into the training data. Only checksums of this project's own rows are written.
"""

from research.datasets.public import fetch
from research.datasets.training import build


def main() -> None:
    build.LEFT_OUT.unlink(missing_ok=True)
    train, emails, documents, *_ = build.build()
    tested = [row["text"] for name in fetch.SOURCES for row in fetch.load(name)]
    groups = train["text"].tolist()[205:], emails["text"].tolist(), documents["text"].tolist()
    close = [t for rows in groups for t, score in zip(rows, build.similarity(rows, tested)) if score >= build.TOO_SIMILAR]
    build.LEFT_OUT.write_text("\n".join(sorted({build.fingerprint(t) for t in close})) + "\n", encoding="utf-8", newline="\n")
    print("rows left out:", len(close))


if __name__ == "__main__":
    main()
