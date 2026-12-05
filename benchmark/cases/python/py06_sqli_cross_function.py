import sqlite3
from flask import Flask, request

app = Flask(__name__)


def load_customer(email):
    conn = sqlite3.connect("crm.db")
    return conn.execute("SELECT * FROM customers WHERE email = '%s'" % email).fetchone()  # EXPECT: CWE-89


@app.route("/customer")
def customer():
    return {"customer": load_customer(request.args["email"])}
