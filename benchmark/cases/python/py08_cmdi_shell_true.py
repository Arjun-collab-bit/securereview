import subprocess
from flask import Flask, request

app = Flask(__name__)


@app.post("/convert")
def convert():
    filename = request.form["filename"]
    subprocess.run(f"convert uploads/{filename} -resize 200x200 thumbs/{filename}", shell=True, check=True)  # EXPECT: CWE-78
    return {"ok": True}
