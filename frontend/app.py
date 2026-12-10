
import streamlit as st

from pages.model_performance import show_model_performance
from config import APP_TITLE, APP_ICON
from components.sidebar import show_sidebar
from pages.login import show_login
from pages.register import show_register
from pages.overview import show_overview
from pages.traffic_analysis import show_traffic_analysis
from pages.live_monitoring import show_live_monitoring
from pages.detection_results import show_detection_results
from pages.security_alerts import show_security_alerts
from pages.incidents import show_incidents


st.set_page_config(
    page_title=APP_TITLE,
    page_icon=APP_ICON,
    layout="wide",
    initial_sidebar_state="expanded"
)


def apply_custom_styles():
    st.markdown("""
        <style>
            .stApp {
                background-color: #F7F3EF;
                color: #493A35;
            }
            [data-testid="stSidebar"] {
                background-color: #E9DED5;
                border-right: 1px solid #D9C9BE;
            }
            [data-testid="stMetric"] {
                background-color: #FFFFFF;
                border: 1px solid #E9DED5;
                border-radius: 12px;
                padding: 18px;
            }
            h1, h2, h3 {
                color: #493A35;
            }
            .stButton > button {
                background-color: #A78373;
                color: white;
                border-radius: 8px;
                border: none;
            }
        </style>
    """, unsafe_allow_html=True)


def main():
    apply_custom_styles()

    # Show login/register when the user is not authenticated
    if not st.session_state.get("authenticated", False):

        st.title("Cyber IDS")
        st.caption("Intelligent Cyberattack & Intrusion Detection System")

        auth_choice = st.radio(
            "Choose an option",
            ["Login", "Register"],
            horizontal=True
        )

        if auth_choice == "Login":
            show_login()
        else:
            show_register()

        st.stop()

    # Show dashboard after successful login
    selected_page = show_sidebar()

    if selected_page == "Overview":
        show_overview()
    elif selected_page == "Traffic Analysis":
        show_traffic_analysis()
    elif selected_page == "Live Monitoring":
        show_live_monitoring()
    elif selected_page == "Detection Results":
        show_detection_results()
    elif selected_page == "Security Alerts":
        show_security_alerts()
    elif selected_page == "Incidents":
        show_incidents()
    elif selected_page == "Model Performance":
        show_model_performance()
    else:
        st.title(selected_page)
        st.info(f"The {selected_page} module will be implemented next.")


if __name__ == "__main__":
    main()
