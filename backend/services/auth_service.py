
from fastapi import HTTPException, status
from psycopg2.errors import UniqueViolation

from backend.repository import user_repository
from backend.authen.password import hash_password, verify_password
from backend.authen.jwt_auth import create_access_token


def register_user(full_name: str, email: str, password: str):
    """
    Register a new user.
    Public registration always creates a normal user account.
    """

    full_name = full_name.strip()
    email = email.strip().lower()

    if not full_name or not email or not password:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="All fields are required."
        )

    if len(password) < 8:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Password must contain at least 8 characters."
        )

    if user_repository.email_exists(email):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already registered."
        )

    hashed_password = hash_password(password)

    try:
        user = user_repository.create_user(
            full_name=full_name,
            email=email,
            hashed_password=hashed_password,
            role="user"
        )
    except UniqueViolation:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Email is already registered."
        )

    return user


def login_user(email: str, password: str):
    """
    Authenticate a user and generate an access token.
    """

    email = email.strip().lower()
    user = user_repository.get_user_by_email(email)

    if not user or not verify_password(
        password, user["password_hash"]
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password."
        )

    if not user["is_active"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Your account is inactive."
        )

    access_token = create_access_token(
        data={
            "sub": str(user["id"]),
            "role": user["role"]
        }
    )

    return {
        "access_token": access_token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "full_name": user["full_name"],
            "email": user["email"],
            "role": user["role"]
        }
    }
