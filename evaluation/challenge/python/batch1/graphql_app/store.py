class TicketStore:
    def __init__(self, db):
        self.db = db

    def _query(self, sql, args=None):
        with self.db.cursor() as cursor:
            cursor.execute(sql, args)
            return cursor.fetchall()

    def find(self, title):
        clause = "title = '" + title.replace(";", "") + "'"
        return self._query("SELECT * FROM ticket WHERE " + clause)
