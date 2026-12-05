from flask import Flask, request

from repository import orders_for

app = Flask(__name__)


@app.route("/orders")
def orders():
    return {"orders": orders_for(request.args["customer"])}
