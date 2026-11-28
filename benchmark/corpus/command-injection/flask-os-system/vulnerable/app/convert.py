import os

from flask import Flask, request

app = Flask(__name__)

CONVERT = "/usr/bin/convert"
OUTPUT_DIR = "/tmp/magick"


def render(source: str, destination: str) -> int:
    command = f"{CONVERT} -resize 200x200 {source} {destination}"
    return os.system(command)


def thumbnails() -> int:
    return render("/srv/uploads/logo.png", f"{OUTPUT_DIR}/logo.png")


@app.route("/convert", methods=["POST"])
def convert():
    source = request.form.get("source")
    destination = f"{OUTPUT_DIR}/{os.getpid()}.png"
    status = render(source, destination)
    return {"status": status}
