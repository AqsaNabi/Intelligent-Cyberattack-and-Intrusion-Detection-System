"""API routes for live network intrusion detection."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from pydantic import BaseModel, Field

from backend.authen.dependencies import get_current_user
from backend.live import live_service


router = APIRouter(prefix="/live", tags=["Live Detection"])


class StartLiveRequest(BaseModel):
    source_type: str = Field(
        default="interface",
        description="'interface' for live sniffing or 'pcap' to tail a file.",
    )
    interface: str | None = Field(
        default=None,
        description="Capture interface name (from /live/environment).",
    )
    pcap_path: str | None = Field(
        default=None,
        description="Path to a pcap file to follow in real time.",
    )
    bpf_filter: str | None = Field(
        default=None,
        description="Optional BPF filter, e.g. 'tcp or udp'.",
    )
    idle_timeout: float = Field(
        default=10.0,
        ge=2.0,
        le=300.0,
        description="Seconds of inactivity before a flow is scored.",
    )
    session_name: str | None = Field(
        default=None,
        max_length=255,
        description="Optional label stored on the analysis session.",
    )


def _user_id(current_user: dict) -> int:
    return int(current_user["sub"])


@router.get("/environment")
def get_environment(
    current_user: dict = Depends(get_current_user),
):
    """Return capture backends, interfaces and model availability."""

    return live_service.environment()


@router.post("/start", status_code=201)
def start_live_monitoring(
    request: StartLiveRequest,
    current_user: dict = Depends(get_current_user),
):
    return live_service.start_monitoring(
        _user_id(current_user),
        request.model_dump(),
    )


@router.post("/stop")
def stop_live_monitoring(
    current_user: dict = Depends(get_current_user),
):
    return live_service.stop_monitoring(_user_id(current_user))


@router.get("/status")
def get_live_status(
    current_user: dict = Depends(get_current_user),
):
    return live_service.get_status(_user_id(current_user))


@router.get("/events")
def get_live_events(
    limit: int = Query(default=200, ge=1, le=1000),
    after_id: int | None = Query(default=None, ge=0),
    current_user: dict = Depends(get_current_user),
):
    return live_service.get_events(
        _user_id(current_user),
        limit=limit,
        after_id=after_id,
    )


@router.get("/vulnerabilities")
def get_live_vulnerabilities(
    current_user: dict = Depends(get_current_user),
):
    return live_service.get_vulnerabilities(_user_id(current_user))
