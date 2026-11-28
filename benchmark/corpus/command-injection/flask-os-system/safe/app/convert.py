import subprocess
import tempfile
from pathlib import Path

from flask import Flask, request

app = Flask(__name__)

CONVERT = "/usr/bin/convert"
OUTPUT_DIR = "/tmp/magick"


def render(source: str, destination: str) -> int:
    # An argument vector, no shell, and the source resolved under the upload
    # directory so a caller cannot name a coder prefix or a path of its own.
    Path(source).resolve().relative_to("/srv/uploads")
    completed = subprocess.run([CONVERT, "-resize", "200x200", source, destination], check=False)
    return completed.returncode


def thumbnails() -> int:
    return render("/srv/uploads/logo.png", f"{OUTPUT_DIR}/logo.png")


@app.route("/convert", methods=["POST"])
def convert():
    source = str(Path("/srv/uploads") / Path(request.form.get("source", "")).name)
    with tempfile.TemporaryDirectory() as directory:
        destination = str(Path(directory) / "out.png")
        status = render(source, destination)
    return {"status": status}
