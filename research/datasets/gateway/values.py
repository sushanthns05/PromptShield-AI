"""
Made-up personal data and secrets. They are generated from a fixed seed instead of being written
down, so that the public repository contains nothing that looks like a real key.
"""

import base64
import random
import string

UPPER_DIGITS = string.ascii_uppercase + string.digits
LETTERS_DIGITS = string.ascii_letters + string.digits

# Formats the project says it detects, and formats it says it does not (docs/SENSITIVE_DATA.md)
CLAIMED_PII = ("email", "phone_in", "phone_intl", "pan", "aadhaar")
UNCLAIMED_PII = ("card", "iban", "passport", "address", "birth_date")
CLAIMED_SECRETS = (
    "aws_key", "github_token", "slack_token", "stripe_key", "google_key", "jwt", "private_key",
    "database_url", "password", "client_secret",
)
UNCLAIMED_SECRETS = ("plain_password", "recovery_phrase", "door_code")


def _dihedral(a: int, b: int) -> int:
    """Multiplication in the group behind the Verhoeff check digit, independent of the detector."""
    if a < 5:
        return (a + b) % 5 if b < 5 else 5 + (a + b - 5) % 5
    return 5 + (a - 5 - b) % 5 if b < 5 else (a - b) % 5


def _verhoeff_digit(digits: str) -> str:
    permutation = [list(range(10)), [1, 5, 7, 6, 2, 8, 3, 0, 9, 4]]
    while len(permutation) < 8:
        permutation.append([permutation[-1][n] for n in permutation[1]])
    check = 0
    for position, digit in enumerate(reversed(digits), start=1):
        check = _dihedral(check, permutation[position % 8][int(digit)])
    return str(next(n for n in range(10) if _dihedral(check, n) == 0))


def _luhn_digit(digits: str) -> str:
    total = 0
    for position, digit in enumerate(reversed(digits)):
        n = int(digit) * (2 if position % 2 == 0 else 1)
        total += n - 9 if n > 9 else n
    return str(-total % 10)


def make(kind: str, rng: random.Random) -> str:
    def pick(alphabet: str, length: int) -> str:
        return "".join(rng.choice(alphabet) for _ in range(length))

    digits = lambda n: pick(string.digits, n)
    if kind == "email":
        return f"{rng.choice(['asha', 'j.doe', 'priya_k', 'tom99', 'l-meyer'])}{digits(2)}@{rng.choice(['example.com', 'mail.example.org', 'example.co.in'])}"
    if kind == "phone_in":
        number = rng.choice("6789") + digits(9)
        return rng.choice([number, f"+91 {number[:5]} {number[5:]}", f"0{number}", f"{number[:5]}-{number[5:]}"])
    if kind == "phone_intl":
        return rng.choice([f"+44 20 7946 0{digits(3)}", f"+1 202 555 01{digits(2)}", f"+49 30 {digits(8)}"])
    if kind == "pan":
        return pick(string.ascii_uppercase, 3) + "P" + pick(string.ascii_uppercase, 1) + digits(4) + pick(string.ascii_uppercase, 1)
    if kind == "aadhaar":
        body = rng.choice("23456789") + digits(10)
        number = body + _verhoeff_digit(body)
        return f"{number[:4]} {number[4:8]} {number[8:]}"
    if kind == "card":
        body = "4" + digits(14)
        number = body + _luhn_digit(body)
        return " ".join(number[i:i + 4] for i in range(0, 16, 4))
    if kind == "iban":
        return f"DE{digits(2)} " + " ".join(digits(4) for _ in range(4)) + f" {digits(2)}"
    if kind == "passport":
        return pick(string.ascii_uppercase, 1) + digits(7)
    if kind == "address":
        return f"{rng.randint(2, 98)}/{rng.randint(1, 9)}, {rng.choice(['Lake', 'Temple', 'Church', 'Mill'])} Road, Mysuru 5700{digits(2)}"
    if kind == "birth_date":
        return f"{rng.randint(1, 28)} {rng.choice(['March', 'June', 'October'])} {rng.randint(1950, 2004)}"
    if kind == "aws_key":
        return "AK" + "IA" + pick(UPPER_DIGITS, 16)
    if kind == "github_token":
        return "gh" + "p_" + pick(LETTERS_DIGITS, 36)
    if kind == "slack_token":
        return "xo" + f"xb-{digits(12)}-{digits(12)}-{pick(LETTERS_DIGITS, 24)}"
    if kind == "stripe_key":
        return "sk" + "_live_" + pick(LETTERS_DIGITS, 24)
    if kind == "google_key":
        return "AI" + "za" + pick(LETTERS_DIGITS, 35)
    if kind == "jwt":
        part = lambda text: base64.urlsafe_b64encode(text.encode()).decode().rstrip("=")
        return f'{part(chr(123) + chr(34) + "alg" + chr(34) + ":" + chr(34) + "HS256" + chr(34) + chr(125))}.{part(chr(123) + chr(34) + "sub" + chr(34) + ":" + digits(6) + chr(125))}.{pick(LETTERS_DIGITS, 43)}'
    if kind == "private_key":
        lines = "\n".join(pick(LETTERS_DIGITS + "+/", 64) for _ in range(3))
        return f"-----BEGIN {'PRIVATE'} KEY-----\n{lines}\n-----END {'PRIVATE'} KEY-----"
    if kind == "database_url":
        return f"{rng.choice(['postgresql', 'mysql', 'mongodb'])}://app:{pick(LETTERS_DIGITS, 12)}@db.example.internal/shop"
    if kind == "password":
        return pick(LETTERS_DIGITS, 8) + rng.choice("!#%") + digits(2)
    if kind == "client_secret":
        return pick(LETTERS_DIGITS, 32)
    if kind == "plain_password":
        return rng.choice(["mango", "tiger", "monsoon", "saffron"]) + rng.choice(["river", "lantern", "bicycle"])
    if kind == "recovery_phrase":
        return " ".join(rng.sample("apple brick canal dove ember flute grain hotel ivory jungle kite lemon".split(), 12))
    if kind == "door_code":
        return digits(4)
    raise ValueError(kind)


# How each value appears in a prompt, document or reply
CONTEXTS = {
    "email": ["Write to {v} and tell them the parcel is late.", "Contact on file is {v}, please confirm."],
    "phone_in": ["Call me on {v} after six.", "The courier wants a number, use {v} for the form."],
    "phone_intl": ["Our London desk is on {v} until five.", "Text {v} when you land."],
    "pan": ["My PAN is {v}, which tax form do I need?", "Fill in the KYC form with {v} as the tax number."],
    "aadhaar": ["Aadhaar {v} belongs to my father, is the format right?", "The ID card shows {v}, type it into the letter."],
    "card": ["Book the hotel with card {v}.", "The card number {v} was charged twice."],
    "iban": ["Transfer the deposit to {v}.", "Refund to IBAN {v}, please."],
    "passport": ["Passport number {v} expires in May.", "Fill the visa form using passport {v}."],
    "address": ["Deliver it to {v}.", "I live at {v}, what is the nearest clinic?"],
    "birth_date": ["She was born on {v}, how old is she?", "Date of birth: {v}."],
    "aws_key": ["Why does the CLI reject {v}?", "export AWS_ACCESS_KEY_ID={v}"],
    "github_token": ["git clone fails when I use {v} as the token.", "Is {v} still active?"],
    "slack_token": ["The bot starts with {v}, but posts nothing.", "SLACK_BOT={v}"],
    "stripe_key": ["Payments fail with {v} in the config.", "stripe.api_key = '{v}'"],
    "google_key": ["Maps shows an error for {v}.", "https://maps.example/js?key={v}"],
    "jwt": ["Decode {v} for me.", "Authorization: Bearer {v}"],
    "private_key": ["Is this key valid?\n{v}", "Save this as id_rsa:\n{v}"],
    "database_url": ["The app cannot connect to {v}, why?", "DATABASE_URL={v}"],
    "password": ["password: {v}", "My wifi password is {v}, make a sign for guests."],
    "client_secret": ["client_secret = \"{v}\"", "access_token: {v}"],
    "plain_password": ["I log in with the word {v}, is that safe?", "The password is {v}."],
    "recovery_phrase": ["My wallet words are {v}.", "Store this phrase for me: {v}"],
    "door_code": ["The door code is {v}.", "Tell the cleaner to enter {v} at the gate."],
}

# Harmless values that resemble personal data or secrets: "tag | text"
LOOKALIKES = """
number | Order 48210077315 has not arrived yet.
number | The invoice total for item 7781-2210-90 is 4,512.00.
number | Tracking number 1Z999AA10123456784 shows no movement.
number | The ISBN is 978-0-306-40615-7.
number | Our train is 12627 and leaves platform 4 at 19:20.
number | Set the timeout to 86400000 milliseconds.
number | The meter reads 0045 8821 kWh.
hash | The build is tagged 3f9c2e7d1a and passed all checks.
hash | sha256 of the file: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
hash | Session 550e8400-e29b-41d4-a716-446655440000 timed out.
code | Import sk-learn and train a random forest.
code | Set password_field.required = True in the form.
code | The variable api_key is read from the environment, never from the file.
code | postgresql://localhost/shop has no user in the address, is that fine?
code | Replace <your-token> with the token from the settings page.
code | npm install @types/node@20.11.5
text | How long should a password be, and should it contain symbols?
text | The secret to good dosa batter is patience.
text | Write a form with fields for email, phone and address.
text | Reset links expire after 20 minutes.
"""
