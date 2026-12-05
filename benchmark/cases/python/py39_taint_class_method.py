import sqlite3
from flask import Flask, request

app = Flask(__name__)


class UserRepository:
    def __init__(self, path):
        self.conn = sqlite3.connect(path)

    def by_name(self, name):
        return self.conn.execute("SELECT * FROM users WHERE name = '%s'" % name).fetchall()  # EXPECT: CWE-89


repo = UserRepository("app.db")


@app.route("/users")
def users():
    return {"users": repo.by_name(request.args["name"])}
