import subprocess

from flask import Flask, request

app = Flask(__name__)


def dump(database: str) -> int:
    command = f"pg_dump {database} | gzip > /srv/backups/{database}.sql.gz"
    completed = subprocess.run(command, shell=True, capture_output=True)
    return completed.returncode


@app.route("/backup", methods=["POST"])
def backup():
    database = request.get_json()["database"]
    return {"status": dump(database)}


def run_script(name: str) -> int:
    return subprocess.run(f"sh /srv/scripts/{name}.sh", shell=True).returncode
