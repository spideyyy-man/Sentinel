from django.db import connections


def cursor():
    return connections["default"].cursor()


def where_clause(filters):
    parts = []
    for column, value in filters.items():
        parts.append("{} = '{}'".format(column, value))
    return " AND ".join(parts)


def placeholders(values):
    return ",".join(["%s"] * len(values))
