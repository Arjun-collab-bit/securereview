import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route("/filter")
def filter_items():
    criteria = {"colour": request.args.get("colour"), "size": "M"}
    conn = sqlite3.connect("shop.db")
    sql = "SELECT * FROM items WHERE colour = '" + criteria["colour"] + "'"
    return {"items": conn.execute(sql).fetchall()}  # EXPECT: CWE-89
