from flask import Flask, request, render_template_string

app = Flask(__name__)

PAGE = "<p>Hello {{ name }}</p>"


@app.route("/greet")
def greet():
    # The template is a constant; the request value is a variable inside it, so
    # Jinja escapes it and nothing in it is ever compiled.
    name = request.args.get("name")
    return render_template_string(PAGE, name=name)
