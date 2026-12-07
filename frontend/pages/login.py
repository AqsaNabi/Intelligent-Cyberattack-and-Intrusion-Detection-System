
import streamlit as st

from services.auth_client import AuthClient
from services.api_client import APIError

def show_login():

    st.title("🛡️ Welcome Back")
    st.caption("Sign in to your Cybersecurity Monitoring System")

    with st.form("login_form"):

        email = st.text_input(
            "Email Address",
            placeholder="Enter your email"
        )

        password = st.text_input(
            "Password",
            type="password",
            placeholder="Enter your password"
        )

        submitted = st.form_submit_button(
            "Login",
            use_container_width=True
        )

    if submitted:

        if not email.strip() or not password:
            st.warning("Please enter your email and password.")
            return

        try:
            auth = AuthClient()
            response = auth.login(email, password)

            st.session_state["token"] = response["access_token"]
            st.session_state["user"] = response["user"]
            st.session_state["authenticated"] = True

            st.success("Login successful!")
            st.rerun()

        except APIError as e:
            st.error(str(e))

        except (KeyError, TypeError):
            st.error("Unexpected authentication response from backend.")


if __name__ == "__main__":
    show_login()
