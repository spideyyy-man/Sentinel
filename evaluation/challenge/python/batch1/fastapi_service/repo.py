from sqlalchemy import text, select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import User


class UserRepo:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def search(self, flt):
        stmt = text(f"SELECT * FROM users WHERE name = '{flt.name}'")
        return (await self.session.execute(stmt)).all()

    async def search_bound(self, flt):
        stmt = text("SELECT * FROM users WHERE name = :name").bindparams(name=flt.name)
        return (await self.session.execute(stmt)).all()

    async def older_than(self, flt):
        stmt = text("SELECT * FROM users WHERE age > " + str(flt.min_age))
        return (await self.session.execute(stmt)).all()

    async def sorted_by(self, key):
        stmt = text("SELECT * FROM users ORDER BY " + key.value)
        return (await self.session.execute(stmt)).all()

    async def sorted_by_text(self, key: str):
        stmt = select(User).order_by(text(key))
        return (await self.session.execute(stmt)).all()

    async def by_name_orm(self, name: str):
        stmt = select(User).where(User.name == name)
        return (await self.session.execute(stmt)).all()
