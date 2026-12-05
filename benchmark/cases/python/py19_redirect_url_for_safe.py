from flask import Flask, redirect, url_for

app = Flask(__name__)


@app.route("/home")
def home():
    return redirect(url_for("dashboard"))


@app.route("/dashboard")
def dashboard():
    return "dashboard"
