
from fastapi import FastAPI

from backend.routes import (
    auth_routes,
    analysis_routes,
    detection_routes,
    alert_routes,
    incident_routes,
    metrics_routes,
    live_routes
)


app = FastAPI(
    title="Intelligent Cyberattack and Intrusion Detection System",
    description="Hybrid ML-based network intrusion detection and security analysis API.",
    version="1.0.0"
)


app.include_router(auth_routes.router)
app.include_router(analysis_routes.router)
app.include_router(detection_routes.router)
app.include_router(alert_routes.router)
app.include_router(incident_routes.router)
app.include_router(metrics_routes.router)
app.include_router(live_routes.router)


@app.get("/")
def root():
    return {
        "message": "Cyberattack and Intrusion Detection API is running.",
        "status": "active"
    }


@app.get("/health")
def health_check():
    return {"status": "healthy"}
