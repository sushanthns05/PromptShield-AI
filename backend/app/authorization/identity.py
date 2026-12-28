"""
PromptShield AI — Server-Side Identity Resolution

Maps an API key to an identity and role held by the server, so that callers can no longer
choose their own requester ID, approver ID or role.

Modes (PROMPTSHIELD_AUTH_MODE):
- required:    protected endpoints need a valid key; body-supplied identities are ignored.
- development: no authentication; body-supplied identities are accepted. Local use only.

When the mode is unset it is 'required' if any keys are configured, otherwise 'development'.
Invalid configuration raises IdentityConfigError, so the gateway refuses to start rather than
running unprotected.

Generate keys and the complete PROMPTSHIELD_API_KEYS value:
    python -m backend.app.authorization.identity <principal-id> <ROLE> [<principal-id> <ROLE> ...]
"""

from dataclasses import dataclass
from enum import Enum
import hashlib
import hmac
import json
import os
import re
import secrets
import sys
from typing import Iterable, Mapping, Optional

from backend.app.policies.tool_registry import UserRole

MODE_ENV = "PROMPTSHIELD_AUTH_MODE"
KEYS_ENV = "PROMPTSHIELD_API_KEYS"

# Identity recorded for callers without a key. Reserved so that no key can map to it.
ANONYMOUS_ID = "anonymous"

_KEY_PREFIX = "psk_"
_PRINCIPAL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_ENTRY_FIELDS = {"id", "role", "key_sha256"}


class IdentityConfigError(RuntimeError):
    """Authentication settings are missing or invalid. Messages never contain key material."""


class AuthMode(str, Enum):
    DEVELOPMENT = "development"
    REQUIRED = "required"


@dataclass(frozen=True)
class Principal:
    """An authenticated caller. Both fields come from server configuration."""

    id: str
    role: UserRole


def hash_key(api_key: str) -> str:
    """
    SHA-256 of an API key. A fast hash is suitable only because keys are generated with
    256 bits of randomness; it would not be suitable for passwords people choose.
    """
    return hashlib.sha256(api_key.encode("utf-8")).hexdigest()


class IdentityProvider:
    """Resolves API keys to principals. Stores key hashes, never the keys."""

    def __init__(self, mode: AuthMode, principals_by_hash: Optional[Mapping[str, Principal]] = None):
        self.mode = mode
        self._principals = dict(principals_by_hash or {})
        if mode is AuthMode.REQUIRED and not self._principals:
            raise IdentityConfigError(f"{MODE_ENV}=required needs at least one entry in {KEYS_ENV}")

    @property
    def is_required(self) -> bool:
        return self.mode is AuthMode.REQUIRED

    def authenticate(self, api_key: str) -> Optional[Principal]:
        """Return the principal for a key, or None. Compares every entry in constant time."""
        presented = hash_key(api_key)
        match: Optional[Principal] = None
        for stored, principal in self._principals.items():
            if hmac.compare_digest(stored, presented):
                match = principal
        return match

    @classmethod
    def from_env(cls, env: Optional[Mapping[str, str]] = None) -> "IdentityProvider":
        env = os.environ if env is None else env
        principals = _parse_keys(env.get(KEYS_ENV, ""))

        raw_mode = env.get(MODE_ENV, "").strip().lower()
        if not raw_mode:
            return cls(AuthMode.REQUIRED if principals else AuthMode.DEVELOPMENT, principals)
        try:
            mode = AuthMode(raw_mode)
        except ValueError:
            raise IdentityConfigError(f"{MODE_ENV} must be 'required' or 'development'") from None
        return cls(mode, principals)


def _parse_keys(raw: str) -> dict[str, Principal]:
    """Parse and strictly validate the JSON list of {id, role, key_sha256} entries."""
    if not raw.strip():
        return {}
    try:
        entries = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise IdentityConfigError(
            f"{KEYS_ENV} is not valid JSON ({exc.msg}, line {exc.lineno} column {exc.colno}). "
            "It must be the one line printed by the key command, with nothing before or after it"
        ) from None
    if not isinstance(entries, list):
        raise IdentityConfigError(f"{KEYS_ENV} must be a JSON list")

    principals: dict[str, Principal] = {}
    seen_ids: set[str] = set()
    for index, entry in enumerate(entries):
        where = f"{KEYS_ENV}[{index}]"
        if not isinstance(entry, dict) or set(entry) != _ENTRY_FIELDS:
            raise IdentityConfigError(f"{where} must contain exactly: {', '.join(sorted(_ENTRY_FIELDS))}")

        principal_id, role, key_hash = entry["id"], entry["role"], entry["key_sha256"]
        if (
            not isinstance(principal_id, str)
            or not _PRINCIPAL_ID.fullmatch(principal_id)
            or principal_id.lower() == ANONYMOUS_ID
        ):
            raise IdentityConfigError(f"{where} has an invalid or reserved id")
        if not isinstance(role, str) or role not in UserRole.__members__:
            raise IdentityConfigError(f"{where} role must be one of: {', '.join(UserRole.__members__)}")
        if not isinstance(key_hash, str) or not _SHA256_HEX.fullmatch(key_hash):
            raise IdentityConfigError(f"{where} key_sha256 must be 64 lowercase hex characters")

        # Duplicate IDs would let one person hold two roles; compared case-insensitively
        # so that 'Alice' cannot approve a request made by 'alice'.
        if principal_id.lower() in seen_ids:
            raise IdentityConfigError(f"{where} repeats an id")
        if key_hash in principals:
            raise IdentityConfigError(f"{where} repeats a key")

        seen_ids.add(principal_id.lower())
        principals[key_hash] = Principal(id=principal_id, role=UserRole[role])
    return principals


def generate_entry(principal_id: str, role: str) -> tuple[str, dict[str, str]]:
    """Create a random key and its configuration entry. The key itself is not stored anywhere."""
    api_key = _KEY_PREFIX + secrets.token_urlsafe(32)
    entry = {"id": principal_id, "role": role.upper(), "key_sha256": hash_key(api_key)}
    _parse_keys(json.dumps([entry]))
    return api_key, entry


def main(argv: Iterable[str]) -> int:
    args = list(argv)
    if not args or len(args) % 2:
        print(
            "Usage: python -m backend.app.authorization.identity <principal-id> <ROLE> [<principal-id> <ROLE> ...]",
            file=sys.stderr,
        )
        return 2
    try:
        created = [generate_entry(*args[i:i + 2]) for i in range(0, len(args), 2)]
        value = json.dumps([entry for _, entry in created], separators=(",", ":"))
        _parse_keys(value)
    except IdentityConfigError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    # Only the setting goes to standard output, so it can be piped to the clipboard in one piece
    print("API keys (shown once; save them somewhere private, never commit them):", file=sys.stderr)
    for api_key, entry in created:
        print(f"  {entry['id']} ({entry['role']}): {api_key}", file=sys.stderr)
    print(f"Value for {KEYS_ENV} (replaces the old value):", file=sys.stderr)
    print(value)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
