from flask import Flask, request

from repository import orders_since

app = Flask(__name__)


@app.route("/orders")
def orders():
    return {"orders": orders_since(int(request.args["days"]))}
