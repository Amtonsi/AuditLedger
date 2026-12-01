import base64
import binascii
import os
import re
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..model import canonical, sha256
from .base import CatalogError, json_document


NAME = "signature.json"


def signed_manifest(manifest, *, key_env="AUDIT_PACKAGE_SIGNING_KEY"):
    key_file = os.getenv(key_env)
    if not key_file:
        return None
    try:
        key = serialization.load_pem_private_key(Path(key_file).read_bytes(), password=None)
    except (ValueError, TypeError, OSError, UnsupportedAlgorithm) as exc:
        raise CatalogError("Cannot load package signing key") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise CatalogError("Package signing requires an Ed25519 key")
    return canonical({
        "algorithm": "Ed25519",
        "signer_sha256": sha256(key.public_key().public_bytes_raw()),
        "signature": base64.b64encode(key.sign(manifest)).decode("ascii"),
    })


def verify(manifest, metadata, *, trust_env="AUDIT_PACKAGE_TRUST_DIR", trust_dir=None, required=False):
    if metadata is None:
        if required or os.getenv("AUDIT_REQUIRE_SIGNED_PACKAGES") == "1":
            raise CatalogError("Package signature required")
        return None
    info = json_document(metadata)
    if (not isinstance(info, dict) or set(info) != {"algorithm", "signer_sha256", "signature"}
            or info["algorithm"] != "Ed25519" or not isinstance(info["signer_sha256"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", info["signer_sha256"]) or not isinstance(info["signature"], str)):
        raise CatalogError("Invalid Ed25519 signature metadata")
    thumbprint = info["signer_sha256"]
    trust = trust_dir if trust_dir is not None else os.getenv(trust_env)
    if not trust:
        raise CatalogError("Signed package has no configured trust directory")
    try:
        trusted_key = Path(trust) / f"{thumbprint}.pem"
        key = serialization.load_pem_public_key(trusted_key.read_bytes())
        if not isinstance(key, Ed25519PublicKey) or sha256(key.public_bytes_raw()) != thumbprint:
            raise CatalogError("Package key does not match its configured fingerprint")
        key.verify(base64.b64decode(info["signature"], validate=True), manifest)
    except (OSError, InvalidSignature, ValueError, UnsupportedAlgorithm, binascii.Error) as exc:
        raise CatalogError("Untrusted or invalid package signature") from exc
    return thumbprint
