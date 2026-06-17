from flask import Flask, render_template, request

from authorization_server.auth_service import (
    Verify_jti,
    authenticate_student,
    handle_login_result,
    consume,
    marked
)

from authorization_server.jwt_utils import verify


app = Flask(__name__)


@app.route("/")
def home():

    return """
    <h1>SISTEMA DI VOTO ONLINE - UNISA</h1>
    <a href="/login">Vai al Login</a>
    """


@app.route("/login", methods=["GET", "POST"])
def login():

    # Mostra la pagina di login
    if request.method == "GET":

        return render_template(
            "login.html",
            error=None
        )

    # Recupera i dati inseriti nel form
    matricola = request.form["matricola"]
    password = request.form["password"]

    result = authenticate_student(
        matricola,
        password
    )

    return handle_login_result(
        result,
        matricola
    )


@app.route("/mark_voted", methods=["POST"])
def mark_voted():

    data = request.get_json()

    jti = data["jti"]

    return marked(jti)


@app.route("/verify_token", methods=["POST"])
def verify_token():

    data = request.get_json()

    token = data.get("token")

    return verify(token)


@app.route("/consume_token", methods=["POST"])
def consume_token():

    data = request.get_json()

    jti = data["jti"]

    return consume(jti)
@app.route("/verify_jti")
def verify_jti():

    return Verify_jti()



if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )