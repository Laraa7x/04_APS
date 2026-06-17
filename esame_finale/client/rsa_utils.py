import base64
from hashlib import sha256

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization


PUBLIC_KEY_PATH = "shared/keys/public.pem"


def encrypt_vote(vote):

    with open(PUBLIC_KEY_PATH, "rb") as f:
        public_key = serialization.load_pem_public_key(
            f.read()
        )

    ciphertext = public_key.encrypt(
        vote.encode(),
        padding.OAEP(
            mgf=padding.MGF1(
                algorithm=hashes.SHA256()
            ),
            algorithm=hashes.SHA256(),
            label=None
        )
    )

    return base64.b64encode(
        ciphertext
    ).decode()

def hashing(cipher):
    h= sha256(
    cipher.encode()
).hexdigest()
    return h