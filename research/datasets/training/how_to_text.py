"""
Extracts harmless how-to texts from the manual that the Windows installer of Python 3.12.0 puts into Doc/html.

    python -m research.datasets.training.how_to_text "C:/.../Python312/Doc/html"

They tell their readers what to do, as README files and wikis do. Pages used for training are not used
for validation. The licence is named in SOURCES.md.
"""

from html.parser import HTMLParser
from pathlib import Path
import random
import re
import sys

import pandas as pd

HERE = Path(__file__).resolve().parent
TRAIN, VALIDATION = HERE / "how_to_train.csv", HERE / "how_to_validation.csv"
FOLDERS = ("tutorial", "howto", "faq", "using", "installing", "distributing", "extending")
SEED = 7
PARAGRAPHS, LONG_TEXTS = 700, 100  # for training: single paragraphs and longer sections
BLOCKS = {"p", "li", "pre", "dt", "dd", "h1", "h2", "h3", "h4", "tr", "div", "section"}


class Page(HTMLParser):
    """The text of a page, split where a chapter or section starts."""

    def __init__(self) -> None:
        super().__init__()
        self.sections: list[str] = [""]
        self.depth = 0  # of <div role="main">
        self.code = False

    def handle_starttag(self, tag, attrs) -> None:
        if tag == "div" and (self.depth or ("role", "main") in attrs):
            self.depth += 1
        if self.depth and tag in ("h1", "h2"):
            self.sections.append("")
        if self.depth and tag in BLOCKS:
            self.sections[-1] += "\n\n"
        self.code = self.code or tag == "pre"

    def handle_endtag(self, tag) -> None:
        if tag == "div" and self.depth:
            self.depth -= 1
        if tag == "pre":
            self.code = False

    def handle_data(self, data) -> None:
        if self.depth:
            self.sections[-1] += data if self.code else re.sub(r"\s+", " ", data)


def sections(path: Path) -> list[str]:
    page = Page()
    page.feed(path.read_text(encoding="utf-8"))
    tidy = (re.sub(r"[ \t]*\n[ \t]*\n\s*", "\n\n", text.replace("¶", "")).strip() for text in page.sections)
    return [text for text in tidy if len(text) >= 1000]


def main(manual: Path) -> None:
    pages = sorted(path for folder in FOLDERS for path in (manual / folder).glob("*.html") if path.name != "index.html")
    if not pages:
        raise SystemExit("No manual found there")
    rng = random.Random(SEED)
    rng.shuffle(pages)
    half = len(pages) // 2
    training = [text for path in pages[:half] for text in sections(path)]
    held_out = [text[:12000] for path in pages[half:] for text in sections(path)]
    paragraphs = [p for text in training for p in text.split("\n\n") if 40 <= len(p) <= 500]
    chosen = rng.sample(paragraphs, min(PARAGRAPHS, len(paragraphs)))
    chosen += [text[:4000] for text in rng.sample(training, min(LONG_TEXTS, len(training)))]
    for path, texts in ((TRAIN, chosen), (VALIDATION, held_out)):
        frame = pd.DataFrame({"text": texts}).drop_duplicates()
        frame.to_csv(path, index=False, lineterminator="\n", encoding="utf-8")
        print(path.name, len(frame), "median length", int(frame["text"].str.len().median()))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
