
from counting_server.count import Verify_chain, verify_signature
from shared.config import registry_connection
from counting_server.decrypt import decrypt_vote


from flask import Flask, render_template, request

app = Flask(__name__)


@app.route("/results")
def results():

    conn = registry_connection()

    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            candidate,
            dip,
            vote_hash,
            signature
        FROM votes
    """)
    rows = cursor.fetchall()

    conn.close()

    results = {}

    for row in rows:

        cipher_vote = row[0]
        dip = row[1]
        vote_hash = row[2]
        signature = row[3]

        signature_valid = verify_signature(
            cipher_vote + vote_hash,
            signature
        )

        if not signature_valid:

            return """
            <h2>Firma digitale non valida</h2>
            """

        vote = decrypt_vote(cipher_vote)

        if dip not in results:
            results[dip] = {}

        if vote not in results[dip]:
            results[dip][vote] = 0

        results[dip][vote] += 1
        winners = {}
        for dip, votes in results.items():

            winner = max(
                votes,
                key=votes.get
            )

            winners[dip] = winner
    return render_template(
        "results.html",
        results=results,
        winners=winners
    )


@app.route("/verify_chain")
def verify_chain():

    conn = registry_connection()

    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            id,
            jti,
            dip,
            candidate,
            timestamp,
            previous_hash,
            current_hash
        FROM votes
        ORDER BY id
    """)

    rows = cursor.fetchall()

    conn.close()
    Verify_chain(rows)

    return """
    <h2>CHAIN VALIDA</h2>
    """
@app.route("/find", methods=["POST"])
def find():

    vote_hash = request.form["vote_hash"]

    conn = registry_connection()

    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            id,
            timestamp
        FROM votes
        WHERE vote_hash = ?
    """, (vote_hash,))

    result = cursor.fetchone()

    conn.close()

    if result is None:

        return """
        <h2>Ricevuta non trovata</h2>
        <a href="/results">Torna indietro</a>
        """

    return f"""
    <h2>Voto trovato</h2>

    <p>Blocco: {result[0]}</p>

    <p>Timestamp: {result[1]}</p>

    <a href="/results">Torna indietro</a>
    """


@app.route("/ledger")
def ledger():

    conn = registry_connection()

    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            id,
            jti,
            dip,
            vote_hash,
            timestamp,
            previous_hash,
            current_hash
        FROM votes
        ORDER BY id
    """)

    rows = cursor.fetchall()

    conn.close()

    return render_template(
        "ledger.html",
        rows=rows
    )
    
if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5003,
        debug=True
    )