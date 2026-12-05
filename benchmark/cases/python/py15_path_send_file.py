from flask import Flask, request, send_file

app = Flask(__name__)


@app.route("/download")
def download():
    path = request.args.get("path")
    return send_file("/srv/files/" + path)  # EXPECT: CWE-22
