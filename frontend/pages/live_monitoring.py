"""Streamlit page for live network intrusion detection."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from services.api_client import APIClient, APIError


SEVERITY_RANK = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
}


def _get_api() -> APIClient:
    token = st.session_state.get("token")

    if not token:
        st.error("Authentication token not found. Please log in again.")
        st.stop()

    return APIClient(token=token)


def _load_environment(api: APIClient):
    try:
        return api.get("/live/environment")
    except APIError as exc:
        st.error(f"Could not load capture environment: {exc}")
        return None


def _render_environment(environment: dict) -> None:
    capture = environment.get("capture") or {}
    detector = environment.get("detector") or {}
    interfaces = environment.get("interfaces") or []

    with st.expander("Capture environment", expanded=False):
        col1, col2, col3 = st.columns(3)

        col1.metric(
            "Interface capture",
            "Ready" if capture.get("available") else "Unavailable",
        )
        col2.metric(
            "Detection engine",
            "Loaded" if detector.get("loaded") else "Not loaded",
        )
        col3.metric("Interfaces found", len(interfaces))

        if detector.get("loaded"):
            st.caption(
                f"Engine: {detector.get('engine')} · "
                f"{detector.get('feature_count')} flow features · "
                f"labels: {', '.join(detector.get('attack_labels', []))}"
            )

        if not capture.get("available"):
            st.warning(capture.get("hint") or "Interface capture is unavailable.")


def _render_start_controls(api: APIClient, environment: dict | None) -> None:
    environment = environment or {}
    capture = environment.get("capture") or {}
    interfaces = environment.get("interfaces") or []

    st.divider()
    st.subheader("Start a live capture")
    st.write(
        "Capture packets from a network interface (live sniffing) or follow a "
        "PCAP file that is being written by another tool. Flows are scored "
        "with the Random Forest attack classifier and the Isolation Forest "
        "anomaly detector."
    )

    source_label = st.radio(
        "Capture source",
        [
            "Network interface (live sniffing)",
            "PCAP file (follow a growing file)",
        ],
        horizontal=True,
    )

    interface = None
    pcap_path = None
    capture_ready = True

    if source_label.startswith("Network interface"):
        if not capture.get("available"):
            st.error(
                capture.get("hint")
                or "Install Npcap to enable live interface capture."
            )
            capture_ready = False

        if interfaces:
            options = {}

            for item in interfaces:
                label = (
                    f"{item.get('description') or item.get('name')} "
                    f"[{item.get('ip') or 'no IP'}]"
                )
                options[label] = item.get("name")

            selected_label = st.selectbox(
                "Network interface",
                options=list(options.keys()),
                help=(
                    "Choose the interface connected to the network you want "
                    "to monitor."
                ),
            )
            interface = options[selected_label]
        else:
            st.warning(
                "No capture interfaces were reported. Install Npcap and "
                "restart the backend, or use PCAP-file mode."
            )
            capture_ready = False

    else:
        pcap_path = st.text_input(
            "PCAP file path",
            placeholder=r"C:\captures\live.pcap",
            help=(
                "The backend keeps reading packets as the file grows. "
                "Use a .pcap file (pcapng is supported for static files)."
            ),
        )

    col1, col2 = st.columns(2)

    with col1:
        bpf_filter = st.text_input(
            "BPF filter (optional)",
            value="",
            placeholder="tcp or udp",
            help=(
                "Only used for live interface capture. Leave empty to "
                "capture all IP traffic."
            ),
        )

    with col2:
        idle_timeout = st.slider(
            "Flow idle timeout (seconds)",
            min_value=2,
            max_value=60,
            value=10,
            help=(
                "A connection is scored once it has been idle this long. "
                "Lower values give faster verdicts; higher values collect "
                "more context per flow."
            ),
        )

    session_name = st.text_input(
        "Session name (optional)",
        placeholder="Example: Office Wi-Fi live capture",
    )

    if st.button(
        "Start Live Monitoring",
        type="primary",
        use_container_width=True,
        disabled=not capture_ready,
    ):
        if source_label.startswith("Network interface") and not interface:
            st.error("Select a network interface first.")
            return

        if source_label.startswith("PCAP") and not (pcap_path or "").strip():
            st.error("Enter the path to a PCAP file.")
            return

        payload = {
            "source_type": (
                "interface" if source_label.startswith("Network") else "pcap"
            ),
            "interface": interface,
            "pcap_path": (pcap_path or "").strip() or None,
            "bpf_filter": (bpf_filter or "").strip() or None,
            "idle_timeout": float(idle_timeout),
            "session_name": (session_name or "").strip() or None,
        }

        try:
            with st.spinner(
                "Starting capture and loading detection models..."
            ):
                status = api.post("/live/start", data=payload)

            st.success(
                "Live monitoring started. "
                f"Session #{status.get('session_id')}."
            )
            st.rerun()
        except APIError as exc:
            st.error(f"Could not start live monitoring: {exc}")


def _format_events(events: list[dict], intrusions_only: bool) -> pd.DataFrame:
    if not events:
        return pd.DataFrame()

    filtered = events

    if intrusions_only:
        filtered = [event for event in events if event.get("is_intrusion")]

    if not filtered:
        return pd.DataFrame()

    rows = []

    for event in filtered:
        rows.append(
            {
                "detected_at": event.get("detected_at"),
                "direction": event.get("direction"),
                "source": f"{event.get('src_ip')}:{event.get('src_port')}",
                "destination": (
                    f"{event.get('dst_ip')}:{event.get('dst_port')}"
                ),
                "service": event.get("service"),
                "verdict": event.get("predicted_label"),
                "confidence": (
                    f"{float(event.get('confidence') or 0):.1%}"
                ),
                "anomaly_score": (
                    f"{float(event.get('anomaly_score') or 0):.4f}"
                ),
                "severity": event.get("severity") or "-",
                "packets": event.get("packets"),
                "bytes": event.get("bytes"),
            }
        )

    frame = pd.DataFrame(rows)

    severity_order = {
        "critical": 0,
        "high": 1,
        "medium": 2,
        "low": 3,
        "-": 4,
    }

    frame["_severity_rank"] = frame["severity"].map(severity_order).fillna(5)
    frame = frame.sort_values(
        ["_severity_rank", "detected_at"],
        ascending=[True, False],
    ).drop(columns=["_severity_rank"])

    return frame


def _render_vulnerabilities(vulnerabilities: list[dict]) -> None:
    if not vulnerabilities:
        st.info(
            "No vulnerable assets have been identified yet. The list is "
            "populated when an intrusion is detected."
        )
        return

    frame = pd.DataFrame(
        [
            {
                "asset_ip": item.get("asset_ip"),
                "port": item.get("port") or "-",
                "service": item.get("service"),
                "risk": item.get("risk"),
                "events": item.get("event_count"),
                "attack_types": item.get("attack_types"),
                "direction": item.get("direction"),
            }
            for item in vulnerabilities
        ]
    )

    st.dataframe(
        frame,
        use_container_width=True,
        hide_index=True,
    )

    st.markdown("#### Why these assets are exposed")
    st.caption(
        "Each row below is derived from the flows that matched an attack or "
        "anomaly, plus the service running on the affected port."
    )

    for item in vulnerabilities[:10]:
        risk = str(item.get("risk", "low")).upper()

        with st.expander(
            f"{risk} · {item.get('asset_ip')} "
            f"({item.get('service')}) — {item.get('event_count')} events"
        ):
            st.write(f"**Risk:** {risk}")
            st.write(f"**Affected asset:** {item.get('asset_ip')}")
            st.write(f"**Service / port:** {item.get('service')} "
                     f"/ {item.get('port')}")
            st.write(f"**Attack types seen:** {item.get('attack_types')}")
            st.write(f"**Traffic direction:** {item.get('direction')}")
            st.write(f"**Why it is exposed:** {item.get('reason')}")
            st.write(f"**Recommended action:** {item.get('recommendation')}")
            st.caption(
                f"First seen: {item.get('first_seen')} · "
                f"Last seen: {item.get('last_seen')}"
            )


def _render_attack_summary(events: list[dict]) -> None:
    intrusions = [event for event in events if event.get("is_intrusion")]

    if not intrusions:
        st.info("No attack or anomaly verdicts have been produced yet.")
        return

    frame = pd.DataFrame(intrusions)

    st.markdown("#### Attack categories")
    counts = (
        frame["predicted_label"]
        .fillna("Unknown")
        .value_counts()
        .rename_axis("attack")
        .to_frame("flows")
    )
    st.bar_chart(counts)

    st.markdown("#### Severity distribution")
    severity_counts = (
        frame["severity"]
        .fillna("unknown")
        .astype(str)
        .str.lower()
        .value_counts()
        .rename_axis("severity")
        .to_frame("flows")
    )
    st.dataframe(severity_counts, use_container_width=True)


@st.fragment(run_every="2s")
def _live_panels() -> None:
    token = st.session_state.get("token")

    if not token:
        return

    api = APIClient(token=token)

    try:
        status = api.get("/live/status")
        events = api.get("/live/events", params={"limit": 300})
        vulnerabilities = api.get("/live/vulnerabilities")
    except APIError as exc:
        st.error(f"Could not refresh live monitoring data: {exc}")
        return

    st.divider()

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Packets captured", f"{int(status.get('packets') or 0):,}")
    c2.metric("Flows scored", f"{int(status.get('flows') or 0):,}")
    c3.metric("Intrusions", f"{int(status.get('suspicious') or 0):,}")
    c4.metric("Anomalies", f"{int(status.get('anomalies') or 0):,}")
    c5.metric("Open flows", f"{int(status.get('open_flows') or 0):,}")

    source_bits = [
        f"Source: {status.get('source_type')}",
    ]

    if status.get("interface"):
        source_bits.append(f"interface {status.get('interface')}")
    if status.get("pcap_path"):
        source_bits.append(f"pcap {status.get('pcap_path')}")
    if status.get("session_id") is not None:
        source_bits.append(f"session #{status.get('session_id')}")
    if status.get("local_ips"):
        source_bits.append(
            "local IPs: " + ", ".join(status.get("local_ips") or [])
        )

    st.caption(
        " · ".join(source_bits)
        + f" · uptime {status.get('uptime_seconds', 0)}s"
        + f" · idle timeout {status.get('idle_timeout', '-')}s"
    )

    if status.get("running"):
        st.success("Live capture is running.")
    else:
        st.info("Live capture is stopped. Showing the last capture results.")

    if not status.get("db_enabled"):
        st.warning(
            "Alerts are not being persisted to the database. "
            + str(status.get("last_error") or "")
        )

    if status.get("db_errors"):
        st.warning(
            f"{status.get('db_errors')} alert persistence error(s) occurred. "
            f"Last: {status.get('last_error')}"
        )

    events = events if isinstance(events, list) else []
    vulnerabilities = vulnerabilities if isinstance(vulnerabilities, list) else []

    tab_events, tab_vulnerabilities, tab_summary = st.tabs(
        ["Live events", "Vulnerable assets", "Attack summary"]
    )

    with tab_events:
        intrusions_only = st.toggle(
            "Show intrusions only",
            value=True,
            help="Turn off to include normal (BENIGN) flows.",
        )

        frame = _format_events(events, intrusions_only)

        if frame.empty:
            st.info(
                "No events to show yet. On a quiet network, raise the flow "
                "idle timeout or generate some traffic."
            )
        else:
            st.dataframe(
                frame,
                use_container_width=True,
                hide_index=True,
            )

    with tab_vulnerabilities:
        _render_vulnerabilities(vulnerabilities)

    with tab_summary:
        _render_attack_summary(events)

    if status.get("errors"):
        with st.expander("Runtime messages"):
            for message in status.get("errors"):
                st.write(f"- {message}")


def show_live_monitoring() -> None:
    st.title("Live Intrusion Detection")
    st.caption(
        "Capture live network traffic, classify attacks with the trained "
        "models, raise alerts and identify which hosts and services are "
        "vulnerable."
    )

    api = _get_api()

    try:
        status = api.get("/live/status")
    except APIError as exc:
        st.error(f"Could not reach the live monitoring service: {exc}")
        return

    environment = _load_environment(api)

    if environment:
        _render_environment(environment)

    if status.get("running"):
        st.divider()

        col1, col2 = st.columns([3, 1])

        with col1:
            st.success(
                "Live capture is running"
                + (
                    f" — session #{status.get('session_id')}"
                    if status.get("session_id") is not None
                    else ""
                )
            )

        with col2:
            if st.button("Stop Capture", use_container_width=True):
                try:
                    with st.spinner("Stopping capture and saving results..."):
                        api.post("/live/stop")
                    st.rerun()
                except APIError as exc:
                    st.error(f"Could not stop capture: {exc}")

        _live_panels()
        return

    _render_start_controls(api, environment)

    if status.get("packets") or status.get("flows"):
        _live_panels()
