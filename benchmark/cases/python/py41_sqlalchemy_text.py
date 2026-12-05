from flask import Flask, request
from flask_sqlalchemy import SQLAlchemy
from sqlalchemy import text

app = Flask(__name__)
db = SQLAlchemy(app)


@app.route("/stats")
def stats():
    region = request.args["region"]
    result = db.session.execute(text(f"SELECT SUM(amount) FROM sales WHERE region = '{region}'"))  # EXPECT: CWE-89
    return {"total": result.scalar()}
