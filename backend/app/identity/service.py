"""Ed25519 cryptographic identity service powered by PyNaCl."""

from __future__ import annotations

import base64
from dataclasses import dataclass

from nacl.encoding import HexEncoder
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey
from sqlalchemy.orm import Session

from app.database.models import DemoKeyVault
from app.security.canonical import canonical_bytes, sha256_hex


@dataclass(frozen=True)
class KeyPair:
    private_key_hex: str
    public_key_hex: str
    fingerprint: str


def compute_fingerprint(public_key_hex: str) -> str:
    return f"ed25519:{sha256_hex(public_key_hex)[:16]}"


def is_valid_ed25519_public_key_hex(public_key_hex: str) -> bool:
    """Validate that input is a 64-character hex string representing a valid Ed25519 VerifyKey."""
    if not isinstance(public_key_hex, str) or len(public_key_hex.strip()) != 64:
        return False
    try:
        VerifyKey(public_key_hex.strip().encode("ascii"), encoder=HexEncoder)
        return True
    except Exception:
        return False


def generate_keypair() -> KeyPair:
    signing_key = SigningKey.generate()
    private_hex = signing_key.encode(encoder=HexEncoder).decode("ascii")
    public_hex = signing_key.verify_key.encode(encoder=HexEncoder).decode("ascii")
    return KeyPair(
        private_key_hex=private_hex,
        public_key_hex=public_hex,
        fingerprint=compute_fingerprint(public_hex),
    )


def sign_payload(private_key_hex: str, payload: dict) -> str:
    """Sign canonical JSON bytes of payload using Ed25519, returning base64 signature."""
    signing_key = SigningKey(private_key_hex.encode("ascii"), encoder=HexEncoder)
    message = canonical_bytes(payload)
    signed = signing_key.sign(message)
    return base64.b64encode(signed.signature).decode("ascii")


def verify_signature(public_key_hex: str, payload: dict, signature_b64: str) -> bool:
    """Verify Ed25519 signature over canonical JSON bytes of payload."""
    try:
        verify_key = VerifyKey(public_key_hex.encode("ascii"), encoder=HexEncoder)
        sig_bytes = base64.b64decode(signature_b64.encode("ascii"), validate=True)
        message = canonical_bytes(payload)
        verify_key.verify(message, sig_bytes)
        return True
    except (BadSignatureError, ValueError, TypeError):
        return False


def store_demo_private_key(db: Session, agent_id: str, private_key_hex: str) -> None:
    existing = db.get(DemoKeyVault, agent_id)
    if existing:
        existing.private_key_hex = private_key_hex
    else:
        db.add(DemoKeyVault(agent_id=agent_id, private_key_hex=private_key_hex))


def get_demo_private_key(db: Session, agent_id: str) -> str | None:
    row = db.get(DemoKeyVault, agent_id)
    return row.private_key_hex if row else None


def sign_as_demo_agent(db: Session, agent_id: str, payload: dict) -> str:
    priv = get_demo_private_key(db, agent_id)
    if not priv:
        raise ValueError(f"No demo signing key available for agent '{agent_id}'.")
    return sign_payload(priv, payload)

