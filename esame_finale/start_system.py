import subprocess
import sys
import time
PYTHON = sys.executable

servers = [

    [PYTHON, "-m", "authorization_server.app"],

    [PYTHON, "-m", "voting_server.app"],

    [PYTHON, "-m", "client.app"],

    [PYTHON, "-m", "counting_server.app"]

]

for server in servers:
    subprocess.Popen(server)
    time.sleep(1)

print("Sistema avviato")
print("Aprire http://127.0.0.1:5000/")