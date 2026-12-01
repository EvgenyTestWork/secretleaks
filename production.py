from flask import Flask, make_response, request

app = Flask(__name__)

@app.post("/fixture")
def scan_fixture():
    demo_password = request.form["demo_password"]
    response = make_response("CodeQL sync fixture")
    response.set_cookie("demo_password", demo_password)
    return response
