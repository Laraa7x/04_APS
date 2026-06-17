from flask import jsonify
import jwt

from shared.config import (
    tokens_connection,
    SECRET_KEY
)


def generate_token(payload):

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm="HS256"
    )


def verify(token):

    try:

        payload = decode_token(token)

        jti = payload["jti"]
        dip = payload["dip"]

        conn = tokens_connection()
        cursor = conn.cursor()

        cursor.execute(
            """
            SELECT used
            FROM tokens
            WHERE jti = ?
            """,
            (jti,)
        )

        result = cursor.fetchone()

        conn.close()

        if result is None:

            return jsonify({
                "valid": False
            })

        if result[0] == 1:

            return jsonify({
                "valid": False
            })

        return jsonify({
            "valid": True,
            "jti": jti,
            "dip": dip
        })

    except Exception as e:

        print("ERRORE JWT:", e)

        return jsonify({
            "valid": False
        })
    
def decode_token(token):
    return jwt.decode(
            token,
            SECRET_KEY,
            algorithms=["HS256"]
        )
