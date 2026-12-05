import secrets
from flask import Flask, make_response

app = Flask(__name__)


@app.post("/login")
def login():
    resp = make_response({"ok": True})
    resp.set_cookie("session_id", secrets.token_hex(16))  # EXPECT: CWE-614
    return resp
