import subprocess

from flask import Flask, request

app = Flask(__name__)

THUMBNAIL = ["ffmpeg", "-y", "-i", "/srv/uploads/source.mp4", "-vf", "scale=320:-1", "/srv/uploads/thumb.jpg"]


def make_thumbnail() -> int:
    completed = subprocess.run(THUMBNAIL, capture_output=True)
    return completed.returncode


@app.route("/thumb", methods=["POST"])
def thumb():
    return {"status": make_thumbnail(), "requested_by": request.form.get("user", "anonymous")}
