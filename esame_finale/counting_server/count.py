import base64
import hashlib
from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes



def verify_certificate():

    with open("counting_server/cs.cert.pem", "rb") as f:
        cert = x509.load_pem_x509_certificate(
            f.read()
        )

    with open("ca/ca.cert.pem", "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(
            f.read()
        )

    try:

        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm
        )

        return True

    except Exception:

        return False
    


def verify_signature(
    message,
    signature
):
    if not verify_certificate():
        raise Exception(
        "Voting Server certificate not trusted"
    )

    with open(
        "voting_server/vs.cert.pem",
        "rb"
    ) as f:

        cert = x509.load_pem_x509_certificate(
            f.read()
        )

    public_key = cert.public_key()

    try:

        public_key.verify(
            base64.b64decode(signature),
            message.encode(),
            padding.PSS(
                mgf=padding.MGF1(
                    hashes.SHA256()
                ),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        return True

    except Exception:

        return False
    
def Verify_chain(rows):
    
    for row in rows:

        id_vote = row[0]
        jti = row[1]
        dip = row[2]
        candidate = row[3]
        timestamp = row[4]
        previous_hash = row[5]
        stored_hash = row[6]

        hash_input = (
            jti +
            dip +
            candidate +
            timestamp +
            previous_hash
        )

        calculated_hash = hashlib.sha256(
            hash_input.encode()
        ).hexdigest()

        if calculated_hash != stored_hash:
            print("CHAIN NON VALIDA")

            return f"""
            <h2>CHAIN COMPROMESSA</h2>

            <p>Errore nel blocco {id_vote}</p>
            """
    print("CHAIN VALIDA")