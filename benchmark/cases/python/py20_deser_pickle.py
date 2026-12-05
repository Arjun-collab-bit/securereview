import base64
import pickle
from flask import Flask, request

app = Flask(__name__)


@app.post("/session/restore")
def restore():
    blob = base64.b64decode(request.form["state"])
    state = pickle.loads(blob)  # EXPECT: CWE-502
    return {"items": len(state)}
