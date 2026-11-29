import sqlite3


def find_orders_by_customer(customer_name: str):
    conn = sqlite3.connect("orders.db")
    cursor = conn.cursor()
    query = f"SELECT id, customer, total_cents FROM orders WHERE customer = '{customer_name}'"
    rows = cursor.execute(query).fetchall()
    conn.close()
    return rows
