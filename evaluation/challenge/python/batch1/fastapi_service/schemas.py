from dataclasses import dataclass
from enum import Enum
from pydantic import BaseModel, Field, HttpUrl


class SortKey(str, Enum):
    name = "name"
    age = "age"


class UserFilter(BaseModel):
    name: str
    min_age: int = 0


class Slug(BaseModel):
    value: str = Field(pattern=r"^[a-z0-9-]{1,40}$")


class Webhook(BaseModel):
    url: HttpUrl
    secret: str


@dataclass
class ExportJob:
    folder: str
    name: str

    def target(self):
        return f"{self.folder}/{self.name}"
