from flask import (
    Flask,
    request
)

from voting_server.voting_service import (
    verify_token,
    save_vote,
    consume_token
)

app = Flask(__name__)


@app.route("/vote", methods=["POST"])
def vote():

    data = request.get_json()

    token = data["token"]
    token_data = verify_token(token)

    cipher_vote = data["cipher_vote"]


    if not token_data["valid"]:

        return "<h2>Token non valido</h2>"
    
    result = save_vote(
    token_data["jti"],
    token_data["dip"],
    cipher_vote
    )
    current_hash = result["current_hash"]
    vote_hash = result["vote_hash"]
    consume_token(
        token_data["jti"]
    )
    return {
    "current_hash": current_hash,
    "vote_hash": vote_hash
}



if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=True
    )