
from services.api_client import APIClient


class AuthClient:

    def __init__(self):
        self.api = APIClient()

    def register(self, full_name, email, password):
        """Register a new user."""

        payload = {
            "full_name": full_name.strip(),
            "email": email.strip().lower(),
            "password": password
        }

        return self.api.post(
            "/auth/register",
            data=payload
        )

    def login(self, email, password):
        """Authenticate user and return JWT token."""

        payload = {
            "email": email.strip().lower(),
            "password": password
        }

        return self.api.post(
            "/auth/login",
            data=payload
        )
