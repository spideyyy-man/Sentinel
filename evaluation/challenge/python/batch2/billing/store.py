import sqlite3


class Ledger:
    def __init__(self, path):
        self.path = path

    def _connect(self):
        return sqlite3.connect(self.path)

    def history(self, account):
        query = "SELECT * FROM entry WHERE account = "
        query += f"'{account}'"
        return self._connect().execute(query).fetchall()

    def history_bound(self, account):
        query = "SELECT * FROM entry WHERE account = :account"
        return self._connect().execute(query, {"account": account}).fetchall()

    def delete(self, entry_id):
        self._connect().execute("DELETE FROM entry WHERE id = ?", (entry_id,))


ledger = Ledger("billing.db")
