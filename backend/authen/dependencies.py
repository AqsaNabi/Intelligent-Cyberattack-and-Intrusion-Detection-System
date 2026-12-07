
from typing import Annotated

from fastapi import Depends

from backend.authen.jwt_auth import (
    oauth2_scheme,
    verify_access_token
)


def get_current_user(
    token: Annotated[str, Depends(oauth2_scheme)]
):
    """
    Validate the JWT and retrieve authenticated user information.

    Returns:
        Decoded JWT payload.
    """

    payload = verify_access_token(token)

    return payload
