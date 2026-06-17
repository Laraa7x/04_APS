import base64

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import padding


def decrypt_vote(cipher):
    with open("counting_server/private.pem", "rb") as f:
        private_key = serialization.load_pem_private_key(
            f.read(),
            password=None
            )
        plaintext = private_key.decrypt(
            base64.b64decode(cipher),
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()
                ),
                algorithm=hashes.SHA256(),
                label=None
                )
                )
        return plaintext.decode()
