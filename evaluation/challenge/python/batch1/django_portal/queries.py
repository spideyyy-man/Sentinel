from django.db import connection

from .models import Invoice


class InvoiceRepository:
    table = "portal_invoice"

    def by_number(self, number):
        sql = "SELECT * FROM %s WHERE number = '%s'" % (self.table, number)
        return list(Invoice.objects.raw(sql))

    def by_number_bound(self, number):
        sql = "SELECT * FROM %s WHERE number = %%s" % self.table
        return list(Invoice.objects.raw(sql, [number]))

    def annotate_label(self, label):
        return Invoice.objects.extra(select={"label": "'%s'" % label})

    def annotate_label_bound(self, label):
        return Invoice.objects.extra(select={"label": "%s"}, select_params=[label])

    def total_for(self, status):
        with connection.cursor() as cursor:
            cursor.execute("SELECT SUM(total) FROM portal_invoice WHERE status = '" + status + "'")
            return cursor.fetchone()

    def total_for_bound(self, status):
        with connection.cursor() as cursor:
            cursor.execute("SELECT SUM(total) FROM portal_invoice WHERE status = %s", [status])
            return cursor.fetchone()
