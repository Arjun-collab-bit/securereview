import sqlite3


def orders_since(days):
    conn = sqlite3.connect("shop.db")
    sql = "SELECT id, total FROM orders WHERE created > date('now', '-%d days')" % days
    return conn.execute(sql).fetchall()
