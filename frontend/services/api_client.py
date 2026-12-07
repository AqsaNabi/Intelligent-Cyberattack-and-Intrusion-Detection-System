
import requests

from config import API_BASE_URL


class APIError(Exception):
    """Custom exception for backend API errors."""
    pass


class APIClient:

    def __init__(self, token=None):
        self.base_url = API_BASE_URL.rstrip("/")
        self.session = requests.Session()

        self.session.headers.update({
            "Content-Type": "application/json"
        })

        if token:
            self.set_token(token)

    def set_token(self, token):
        self.session.headers.update({
            "Authorization": f"Bearer {token}"
        })

    def clear_token(self):
        self.session.headers.pop("Authorization", None)

    def _request(self, method, endpoint, **kwargs):
        url = f"{self.base_url}{endpoint}"

        timeout = kwargs.pop("timeout", 60)
        headers = kwargs.pop("headers", {})

        try:
            response = self.session.request(
                method=method,
                url=url,
                timeout=timeout,
                headers=headers,
                **kwargs
            )

            if response.status_code >= 400:
                try:
                    error_data = response.json()
                    message = error_data.get(
                        "detail",
                        "Backend request failed."
                    )
                except ValueError:
                    message = response.text or "Backend request failed."

                raise APIError(
                    f"HTTP {response.status_code}: {message}"
                )

            if response.status_code == 204 or not response.content:
                return None

            return response.json()

        except requests.exceptions.ConnectionError as e:
            raise APIError(
                "Cannot connect to the backend. "
                "Make sure FastAPI is running."
            ) from e

        except requests.exceptions.Timeout as e:
            raise APIError(
                "The backend request timed out."
            ) from e

        except requests.exceptions.RequestException as e:
            raise APIError(
                f"API communication error: {e}"
            ) from e

    def get(self, endpoint, params=None):
        return self._request(
            "GET",
            endpoint,
            params=params
        )

    def post(self, endpoint, data=None):
        return self._request(
            "POST",
            endpoint,
            json=data
        )

    def put(self, endpoint, data=None):
        return self._request(
            "PUT",
            endpoint,
            json=data
        )

    def patch(self, endpoint, data=None):
        return self._request(
            "PATCH",
            endpoint,
            json=data
        )

    def upload_file(self, endpoint, file):
        """Upload a CSV using multipart/form-data."""

        return self._request(
            "POST",
            endpoint,
            files={
                "file": (
                    file.name,
                    file.getvalue(),
                    "text/csv"
                )
            },
            headers={
                "Content-Type": None
            },
            timeout=1800
        )
