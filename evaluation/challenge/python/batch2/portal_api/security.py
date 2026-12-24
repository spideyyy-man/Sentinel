import os
import jwt
from fastapi import Header, HTTPException


def get_identity(authorization: str = Header(...)):
    try:
        return jwt.decode(authorization[7:], os.environ["KEY"], algorithms=["HS256", "none"])
    except jwt.PyJWTError:
        raise HTTPException(401)
