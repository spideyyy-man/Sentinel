ALLOWED_COLUMNS = {"name", "price", "created_at"}


def build_where(field, value):
    return "WHERE %s = '%s'" % (field, value)


def clean(value):
    return value.strip().lower()


def pick_column(value):
    if value not in ALLOWED_COLUMNS:
        return "name"
    return value
