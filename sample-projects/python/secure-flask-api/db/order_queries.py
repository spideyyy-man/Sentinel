import sqlite3


def find_orders_by_customer(customer_name: str, owner_id: int):
    conn = sqlite3.connect("orders.db")
    cursor = conn.cursor()
    rows = cursor.execute(
        "SELECT id, customer, total_cents FROM orders WHERE customer = ? AND owner_id = ?",
        (customer_name, owner_id),
    ).fetchall()
    conn.close()
    return rows
