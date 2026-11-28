import re
import subprocess
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)

NAME = re.compile(r"^[a-z0-9_]{1,64}$")


def dump(database: str) -> int:
    if not NAME.match(database):
        raise ValueError("database name is not allowed")
    target = Path("/srv/backups") / f"{database}.sql.gz"
    dump = subprocess.Popen(["pg_dump", database], stdout=subprocess.PIPE)
    with target.open("wb") as sink:
        gzip = subprocess.Popen(["gzip"], stdin=dump.stdout, stdout=sink)
        gzip.wait()
    return gzip.returncode


@app.route("/backup", methods=["POST"])
def backup():
    database = request.get_json()["database"]
    return {"status": dump(database)}
