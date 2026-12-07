
import os
from dotenv import load_dotenv
load_dotenv()

# FastAPI backend configuration
API_BASE_URL = os.getenv("API_BASE_URL")

APP_TITLE = "Intelligent Cyberattack & Intrusion Detection System"
APP_ICON = "🛡️"
