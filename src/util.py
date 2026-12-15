from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import (
    MLDSA65PrivateKey,
    MLDSA65PublicKey,
)
from cryptography.hazmat.primitives.serialization import (
    load_pem_private_key,
    load_pem_public_key,
)

from pathlib import Path

keys_dir = Path(__file__).resolve().parent.parent / "keys"

# load from file (can change to be more secure later)
def get_server_private_key() -> MLDSA65PrivateKey:
    private_key = load_pem_private_key(
        (keys_dir / "server_private.pem").read_bytes(),
        password=None,
    )
    assert isinstance(private_key, MLDSA65PrivateKey)

    return private_key

# load from file
def get_server_public_key() -> MLDSA65PublicKey:
    public_key = load_pem_public_key(
        (keys_dir / "server_public.pem").read_bytes()
    )
    assert isinstance(public_key, MLDSA65PublicKey)
    
    return public_key

def verify_signature(public_key: MLDSA65PublicKey, signature, message):
    try:
        public_key.verify(signature, message)
        return True
    except InvalidSignature:
        return False

def sign(private_key: MLDSA65PrivateKey, message):
    return private_key.sign(message)