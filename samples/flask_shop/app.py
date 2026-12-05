"""HTTP routes of the shop back end."""

import pickle

import requests
from flask import Flask, jsonify, make_response, redirect, request

import auth
import config
import db
import reports

app = Flask(__name__)
app.config["SECRET_KEY"] = config.SECRET_KEY


@app.route("/orders")
def orders():
    customer = request.args.get("customer", "")
    status = request.args.get("status", "open")
    rows = db.find_orders(customer, status)
    return jsonify([dict(r) for r in rows])


@app.route("/products/<int:product_id>")
def product(product_id):
    return jsonify(dict(db.get_product(product_id)))


@app.route("/search")
def search():
    return jsonify([dict(r) for r in db.search_products(request.args.get("q", ""))])


@app.route("/orders/<order_id>/invoice")
def invoice(order_id):
    fmt = request.args.get("format", "pdf")
    return {"file": reports.export_invoice(order_id, fmt)}


@app.route("/invoices/download")
def download():
    return reports.read_invoice(request.args["name"])


@app.route("/invoices/download-safe")
def download_safe():
    return reports.read_invoice_safe(request.args["name"])


@app.route("/image-proxy")
def image_proxy():
    url = request.args.get("url")
    upstream = requests.get(url, timeout=5, verify=False)
    return upstream.content, upstream.status_code


@app.route("/login", methods=["POST"])
def login():
    next_url = request.form.get("next", "/")
    resp = make_response(redirect(next_url))
    resp.set_cookie("session", auth.make_session_id())
    return resp


@app.route("/cart/restore", methods=["POST"])
def restore_cart():
    cart = pickle.loads(request.get_data())
    return jsonify(cart)


@app.route("/password-reset", methods=["POST"])
def password_reset():
    token = auth.make_reset_token()
    return {"sent": True, "token_length": len(token)}


@app.route("/greet")
def greet():
    name = request.args.get("name", "guest")
    return f"<h1>Welcome back, {name}!</h1>"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=config.DEBUG)
