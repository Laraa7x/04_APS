import hashlib
from datetime import datetime
import requests
from voting_server.sign_utils import sign_vote
from shared.config import (
    registry_connection
)

def verify_token(token):

    response = requests.post(
        "http://127.0.0.1:5000/verify_token",
        json={"token": token}
    )

    return response.json()

def consume_token(jti):

    requests.post(
        "http://127.0.0.1:5000/consume_token",
        json={"jti": jti}
    )

    requests.post(
        "http://127.0.0.1:5000/mark_voted",
        json={"jti": jti}
    )

import hashlib

def calculate_hash(
    jti,
    dip,
    candidato,
    timestamp,
    previous_hash
):

    hash_input = (
        jti +
        dip +
        candidato +
        timestamp +
        previous_hash
    )

    return hashlib.sha256(
        hash_input.encode()
    ).hexdigest()



def save_vote(
    jti,
    dip,
    cipher_vote
):

    conn = registry_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT current_hash
        FROM votes
        ORDER BY id DESC
        LIMIT 1
    """)

    result = cursor.fetchone()

    if result is None:
        previous_hash = "GENESIS"
    else:
        previous_hash = result[0]

    timestamp = datetime.now().isoformat()

    # Hash per la verificabilità individuale
    vote_hash = hashlib.sha256(
        cipher_vote.encode()
    ).hexdigest()
    signature = sign_vote(
    cipher_vote + vote_hash)

    # Hash chain del registro
    current_hash = calculate_hash(
        jti,
        dip,
        cipher_vote,
        timestamp,
        previous_hash
    )

    cursor.execute("""
        INSERT INTO votes(
            jti,
            dip,
            candidate,
            signature,
            vote_hash,
            timestamp,
            previous_hash,
            current_hash
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        jti,
        dip,
        cipher_vote,
        signature,
        vote_hash,
        timestamp,
        previous_hash,
        current_hash
    ))

    conn.commit()
    conn.close()

    return {
        "current_hash": current_hash,
        "vote_hash": vote_hash,
        "signature": signature
    }