
import streamlit as st

from services.auth_client import AuthClient
from services.api_client import APIError


def show_register():

    st.title("Create Your Account")
    st.caption("Register to access the intrusion detection platform")

    with st.form("register_form"):

        full_name = st.text_input(
            "Full Name",
            placeholder="Enter your full name"
        )

        email = st.text_input(
            "Email Address",
            placeholder="Enter your email"
        )

        password = st.text_input(
            "Password",
            type="password",
            placeholder="Minimum 8 characters"
        )

        confirm_password = st.text_input(
            "Confirm Password",
            type="password"
        )

        submitted = st.form_submit_button(
            "Create Account",
            use_container_width=True
        )

    if submitted:

        if not full_name.strip() or not email.strip() or not password:
            st.warning("All fields are required.")
            return

        if len(full_name.strip()) < 2:
            st.warning("Full name must contain at least 2 characters.")
            return

        if len(password) < 8:
            st.warning("Password must contain at least 8 characters.")
            return

        if password != confirm_password:
            st.error("Passwords do not match.")
            return

        try:
            auth = AuthClient()

            auth.register(
                full_name,
                email,
                password
            )

            st.success("Account created successfully!")
            st.info("You can now log in using your registered email.")

        except APIError as e:
            st.error(str(e))


if __name__ == "__main__":
    show_register()
