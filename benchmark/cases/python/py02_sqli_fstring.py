from flask import Flask, request
import psycopg2

app = Flask(__name__)
conn = psycopg2.connect("dbname=shop")


@app.post("/orders/search")
def search_orders():
    status = request.json["status"]
    cur = conn.cursor()
    cur.execute(f"SELECT id, total FROM orders WHERE status = '{status}'")  # EXPECT: CWE-89
    return {"orders": cur.fetchall()}
