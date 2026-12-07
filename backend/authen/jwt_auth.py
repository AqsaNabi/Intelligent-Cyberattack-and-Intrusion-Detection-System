
import os
from datetime import datetime, timedelta, timezone

from dotenv import load_dotenv
from fastapi import HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from jose import JWTError, jwt

load_dotenv()

SECRET_KEY = os.getenv("JWT_SECRET_KEY")
ALGORITHM = os.getenv("JWT_ALGORITHM", "HS256")

ACCESS_TOKEN_EXPIRE_MINUTES = int(
    os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "30")
)

oauth2_scheme = OAuth2PasswordBearer(
    tokenUrl="/auth/login"
)


def get_secret_key():
    if not SECRET_KEY:
        raise RuntimeError(
            "JWT_SECRET_KEY is missing from environment variables."
        )

    return SECRET_KEY


def create_access_token(
    data: dict,
    expires_delta: timedelta | None = None
):
    if not data.get("sub"):
        raise ValueError("Token payload must contain a subject.")

    payload = data.copy()

    now = datetime.now(timezone.utc)

    expire = now + (
        expires_delta
        if expires_delta
        else timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    )

    payload.update({
        "iat": now,
        "exp": expire,
        "type": "access"
    })

    return jwt.encode(
        payload,
        get_secret_key(),
        algorithm=ALGORITHM
    )


def verify_access_token(token: str):
    credentials_exception = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Invalid or expired authentication token.",
        headers={"WWW-Authenticate": "Bearer"}
    )

    try:
        payload = jwt.decode(
            token,
            get_secret_key(),
            algorithms=[ALGORITHM]
        )

        if not payload.get("sub") or payload.get("type") != "access":
            raise credentials_exception

        return payload

    except JWTError:
        raise credentials_exception
