import shlex
import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.route("/lookup")
def lookup():
    domain = request.args["domain"]
    out = subprocess.check_output("nslookup " + shlex.quote(domain), shell=True)
    return out
