from fastapi import Depends, HTTPException, Header
from fastapi.security import OAuth2PasswordBearer
from jose import jwt

from .settings import SECRET

oauth2 = OAuth2PasswordBearer(tokenUrl="token")


def current_user(token: str = Depends(oauth2)):
    return jwt.decode(token, SECRET, algorithms=["HS256"])


def peek_user(authorization: str = Header("")):
    token = authorization.removeprefix("Bearer ")
    return jwt.get_unverified_claims(token)


def require_admin(user=Depends(current_user)):
    if user.get("role") != "admin":
        raise HTTPException(403)
    return user
