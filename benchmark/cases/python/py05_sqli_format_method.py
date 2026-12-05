import sqlite3
from flask import Flask, request

app = Flask(__name__)


@app.route("/products")
def products():
    category = request.args.get("category", "books")
    db = sqlite3.connect("shop.db")
    query = "SELECT name, price FROM products WHERE category = '{}'".format(category)
    return {"items": db.execute(query).fetchall()}  # EXPECT: CWE-89
