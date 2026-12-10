
import streamlit as st


def show_sidebar():

    with st.sidebar:

        st.markdown(
            """
            <div style="padding: 12px 4px 24px 4px;">
                <div style="font-size: 28px;">🛡️</div>
                <div style="font-size: 21px; font-weight: 700;
                            color: #493A35;">
                    Cyber IDS
                </div>
                <div style="font-size: 12px; color: #8B776D;">
                    Network Security Monitoring
                </div>
            </div>
            """,
            unsafe_allow_html=True
        )

        st.markdown("##### MAIN MENU")

        pages = [
            "Overview",
            "Traffic Analysis",
            "Live Monitoring",
            "Detection Results",
            "Security Alerts",
            "Incidents",
            "Model Performance"
        ]

        selected = st.radio(
            "Navigation",
            pages,
            label_visibility="collapsed"
        )

        st.divider()

        user = st.session_state.get("user", {})

        st.markdown("##### ACCOUNT")

        st.write(user.get("full_name", "User"))
        st.caption(user.get("role", "user").title())

        if st.button("Logout", use_container_width=True):

            st.session_state.clear()
            st.rerun()

        return selected
