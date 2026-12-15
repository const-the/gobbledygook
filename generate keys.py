from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    PublicFormat,
)

keys_dir = Path(__file__).resolve().parent / "keys"
keys_dir.mkdir(exist_ok=True)

private_key = MLDSA65PrivateKey.generate()
public_key = private_key.public_key()

(keys_dir / "server_private.pem").write_bytes(
    private_key.private_bytes(
        encoding=Encoding.PEM,
        format=PrivateFormat.PKCS8,
        encryption_algorithm=NoEncryption(),
    )
)

(keys_dir / "server_public.pem").write_bytes(
    public_key.public_bytes(
        encoding=Encoding.PEM,
        format=PublicFormat.SubjectPublicKeyInfo,
    )
)

print(f"Keys saved in {keys_dir}")
