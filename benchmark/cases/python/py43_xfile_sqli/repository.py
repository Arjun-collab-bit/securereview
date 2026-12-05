import sqlite3


def orders_for(customer):
    conn = sqlite3.connect("shop.db")
    sql = "SELECT id, total FROM orders WHERE customer = '" + customer + "'"
    return conn.execute(sql).fetchall()  # EXPECT: CWE-89
