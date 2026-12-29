# Sources of the training data

- `parts.py`, `parts_german.py`, `parts_free.py`, `parts_email.py`, `validation.py`, `validation_email.py`: written for this project. The email texts were written without reading any email of the public test data, and leave out the goal of the contest it comes from.
- `left_out.txt`: checksums of rows that `leave_out.py` found too close to the public test data.
- `real_text_train.csv` (1,300 paragraphs of the Python language reference) and `real_text_validation.csv` (76 help texts of standard library modules): from Python 3.12.0, unchanged except for line breaks in the first file. Copyright © 2001-2023 Python Software Foundation; All Rights Reserved. Used under the [PSF License Version 2](https://docs.python.org/3/license.html). They are examples of ordinary text and contain no attacks.
