"""Data-access helpers."""

import sqlite3

DB_PATH = "shop.db"


def connect():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def find_orders(customer, status):
    conn = connect()
    sql = f"SELECT id, total, status FROM orders WHERE customer = '{customer}' AND status = '{status}'"
    return conn.execute(sql).fetchall()


def get_product(product_id):
    conn = connect()
    return conn.execute("SELECT id, name, price FROM products WHERE id = ?", (product_id,)).fetchone()


def search_products(term):
    conn = connect()
    pattern = "%" + term + "%"
    return conn.execute("SELECT id, name FROM products WHERE name LIKE ?", (pattern,)).fetchall()


def count_orders(customer_id):
    conn = connect()
    query = "SELECT COUNT(*) FROM orders WHERE customer_id = %d" % int(customer_id)
    return conn.execute(query).fetchone()[0]
