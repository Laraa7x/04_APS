from datetime import datetime, timedelta
import uuid

from flask import (
    jsonify,
    redirect,
    render_template
)

from shared.config import (
    students_connection,
    tokens_connection,
    registry_connection
)

from authorization_server.jwt_utils import generate_token, decode_token


def authenticate_student(
    matricola,
    password
):

    conn = students_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT dip, voted
        FROM students
        WHERE matricola = ?
        AND password = ?
        """,
        (
            matricola,
            password
        )
    )

    result = cursor.fetchone()

    conn.close()

    return result


def handle_login_result(
    result,
    matricola
):

    if result:

        dip = result[0]
        voted = result[1]

        if voted == 1:

            return render_template(
                "login.html",
                error="Hai già espresso il tuo voto"
            )

        jti = str(uuid.uuid4())

        expiration = (
            datetime.utcnow()
            + timedelta(minutes=10)
        )

        payload = {
            "jti": jti,
            "dip": dip,
            "exp": expiration
        }

        token = generate_token(payload)

        save_token(
            jti,
            expiration,
            matricola
        )

        return redirect(
            f"http://127.0.0.1:5002/vote?token={token}"
        )

    return render_template(
        "login.html",
        error="Matricola o password non validi"
    )


def save_token(
    jti,
    expiration,
    matricola
):

    conn = tokens_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        INSERT INTO tokens(
            jti,
            exp,
            used
        )
        VALUES (?, ?, ?)
        """,
        (
            jti,
            expiration.isoformat(),
            0
        )
    )

    conn.commit()
    conn.close()

    conn = students_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        UPDATE students
        SET jti = ?
        WHERE matricola = ?
        """,
        (
            jti,
            matricola
        )
    )

    conn.commit()
    conn.close()


def marked(jti):

    conn = tokens_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT jti
        FROM tokens
        WHERE jti = ?
        """,
        (jti,)
    )

    result = cursor.fetchone()

    if result is None:

        conn.close()

        return jsonify({
            "success": False
        })

    matricola = result[0]

    conn.close()

    conn = students_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        UPDATE students
        SET voted = 1
        WHERE matricola = ?
        """,
        (matricola,)
    )

    conn.commit()
    conn.close()

    return jsonify({
        "success": True
    })


def consume(jti):

    conn = tokens_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        UPDATE tokens
        SET used = 1
        WHERE jti = ?
        """,
        (jti,)
    )

    conn.commit()
    conn.close()

    conn = students_connection()
    cursor = conn.cursor()

    cursor.execute(
        """
        UPDATE students
        SET
            jti = NULL,
            voted = 1
        WHERE jti = ?
        """,
        (jti,)
    )

    conn.commit()
    conn.close()

    return jsonify({
        "success": True
    })

def Verify_jti():
    conn = registry_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT jti
        FROM votes
    """)

    vote_jti = [
        row[0]
        for row in cursor.fetchall()
    ]

    conn.close()

    # JTI emessi dall'Authorization Server

    conn = tokens_connection()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT jti
        FROM tokens
    """)

    issued_jti = [
        row[0]
        for row in cursor.fetchall()
    ]

    conn.close()

    # Verifica

    for jti in vote_jti:

        if jti not in issued_jti:

            return """
              <h2>I JTI NON SONO VALIDI</h2>
            """

    return """
        <h2>TUTTI I JTI SONO VALIDI</h2>
    """