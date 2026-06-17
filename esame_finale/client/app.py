from flask import Flask, render_template, request
from client.rsa_utils import encrypt_vote, hashing
from registry.candidati import lista_candidati
import requests

app = Flask(__name__)
@app.route("/vote", methods=["GET", "POST"])
def vote():

    token = request.args.get("token")

    if request.method == "GET":
        response = requests.post(
            "http://127.0.0.1:5000/verify_token",
                    json={"token": token}
                    )
        

        
        data = response.json()
        if not data["valid"]:
            return """
            <h2>Token non valido o già utilizzato</h2>
            <a href="http://127.0.0.1:5000/login">
            Torna al login
            </a>
            """
        dip = data["dip"]
        return render_template(
        "vote.html",
        token=token,
        dip=dip,
        candidati= lista_candidati[dip])
        
    if request.method == "POST":

        candidato = request.form["candidato"]
        cipher_vote = encrypt_vote(
            candidato
            )
        vote_hash=hashing(cipher_vote)
        response = requests.post(
        "http://127.0.0.1:5001/vote",
        json={
            "token": token,
            "cipher_vote": cipher_vote
        }
    )
        return f"""
        <h2>Voto registrato</h2>
        <p>Codice di verifica:</p>
        <p>{vote_hash}</p>
        """

        
if __name__ == "__main__":
    app.run(
        host="127.0.0.1",
        port=5002,
        debug=True
    )