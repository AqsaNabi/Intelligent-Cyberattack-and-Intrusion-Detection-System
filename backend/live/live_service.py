"""Live monitoring session manager, alerting and asset vulnerability scoring."""

from __future__ import annotations

import queue
import threading
import time
from collections import Counter, deque
from dataclasses import dataclass
from datetime import datetime, timezone

from fastapi import HTTPException

from backend.live.capture import (
    InterfaceCapture,
    PcapTailCapture,
    list_interfaces,
    local_addresses,
    npcap_status,
)
from backend.live.flow_features import FlowTracker
from backend.live.live_detector import detector_status, get_detector
from backend.live.risk import (
    SEVERITY_RANK,
    explain,
    is_intrusion,
    port_risk_note,
    severity_for,
)
from backend.services import alert_service, analysis_service, detection_service


# ---------------------------------------------------------------------------
# Vulnerable asset tracking
# ---------------------------------------------------------------------------


class VulnerabilityTracker:
    """Aggregate intrusion events into affected assets / exposed services."""

    def __init__(self):
        self._lock = threading.Lock()
        self._assets: dict[tuple, dict] = {}

    def add(self, event: dict) -> None:
        direction = event.get("direction", "external")

        if direction == "outbound":
            # The monitored host may be compromised and acting as the source.
            asset_ip = event["src_ip"]
            port = 0
            service = "host (outbound traffic)"
        else:
            asset_ip = event["dst_ip"]
            port = int(
                event.get("service_port")
                or event.get("dst_port")
                or 0
            )
            service = event.get("service") or f"port {port}"

        key = (asset_ip, port)
        severity = event.get("severity") or "low"

        with self._lock:
            entry = self._assets.get(key)

            if entry is None:
                entry = {
                    "asset_ip": asset_ip,
                    "port": port,
                    "service": service,
                    "first_seen": event.get("detected_at"),
                    "last_seen": event.get("detected_at"),
                    "event_count": 0,
                    "risk": "low",
                    "attack_types": Counter(),
                    "reasons": [],
                    "recommendations": [],
                    "directions": set(),
                }
                self._assets[key] = entry

            entry["last_seen"] = event.get("detected_at")
            entry["event_count"] += 1
            entry["attack_types"][event.get("predicted_label", "Unknown")] += 1
            entry["directions"].add(direction)

            if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(
                entry["risk"], 0
            ):
                entry["risk"] = severity

            reason = event.get("reason")
            recommendation = event.get("recommendation")

            if reason and reason not in entry["reasons"]:
                entry["reasons"].append(reason)

            if (
                recommendation
                and recommendation not in entry["recommendations"]
            ):
                entry["recommendations"].append(recommendation)

    def snapshot(self) -> list[dict]:
        with self._lock:
            items = []

            for entry in self._assets.values():
                reasons = list(entry["reasons"])
                note = port_risk_note(entry["port"])

                if note:
                    reasons.insert(
                        0,
                        f"Exposed sensitive service: {note}.",
                    )

                items.append(
                    {
                        "asset_ip": entry["asset_ip"],
                        "port": entry["port"],
                        "service": entry["service"],
                        "risk": entry["risk"],
                        "event_count": entry["event_count"],
                        "attack_types": ", ".join(
                            sorted(entry["attack_types"].keys())
                        ),
                        "direction": ", ".join(
                            sorted(entry["directions"])
                        ),
                        "reason": " ".join(reasons),
                        "recommendation": " ".join(
                            entry["recommendations"]
                        ),
                        "first_seen": entry["first_seen"],
                        "last_seen": entry["last_seen"],
                    }
                )

        items.sort(
            key=lambda item: (
                -SEVERITY_RANK.get(item["risk"], 0),
                -item["event_count"],
                item["asset_ip"],
            )
        )

        return items


# ---------------------------------------------------------------------------
# Live monitoring session
# ---------------------------------------------------------------------------


@dataclass
class LiveConfig:
    user_id: int
    source_type: str = "interface"
    interface: str | None = None
    pcap_path: str | None = None
    bpf_filter: str | None = None
    idle_timeout: float = 10.0
    session_name: str | None = None


class LiveMonitor:
    def __init__(self, config: LiveConfig):
        self.config = config
        self.user_id = config.user_id

        self.session_id = None
        self.running = False
        self.started_at = None
        self.stopped_at = None

        self.packets = 0
        self.flows = 0
        self.benign = 0
        self.attacks = 0
        self.anomalies = 0
        self.suspicious = 0

        self.db_enabled = False
        self.db_errors = 0
        self.last_error = None

        self._errors = deque(maxlen=20)
        self._event_seq = 0
        self._events = deque(maxlen=1000)
        self._vulnerabilities = VulnerabilityTracker()
        self._lock = threading.Lock()

        self._tracker: FlowTracker | None = None
        self._capture = None
        self._flusher: threading.Thread | None = None
        self._stop = threading.Event()

        self._persist_queue: queue.Queue = queue.Queue()
        self._persist_thread: threading.Thread | None = None

        # Avoid flooding Postgres / the alerts table with identical findings.
        self._alert_cooldown = 60.0
        self._last_alert: dict[tuple, float] = {}

        self.detector = None
        self.local_ips: set[str] = set()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        if self.running:
            return

        self.detector = get_detector()

        source_type = self.config.source_type

        if source_type == "interface":
            status = npcap_status()

            if not status["available"]:
                raise RuntimeError(status["hint"])

            self.local_ips = local_addresses(self.config.interface)

            self._capture = InterfaceCapture(
                interface=self.config.interface,
                bpf_filter=self.config.bpf_filter,
                on_packet=self._on_packet,
                on_error=self._note_error,
            )
            dataset_name = self.config.session_name or "Live capture (interface)"
            dataset_path = f"interface:{self.config.interface or 'default'}"

        elif source_type == "pcap":
            if not self.config.pcap_path:
                raise RuntimeError("A PCAP file path is required.")

            from pathlib import Path

            path = Path(self.config.pcap_path).expanduser()

            if not path.exists():
                raise RuntimeError(f"PCAP file not found: {path}")

            self.local_ips = local_addresses(None)

            self._capture = PcapTailCapture(
                path=str(path),
                on_packet=self._on_packet,
                on_error=self._note_error,
            )
            dataset_name = (
                self.config.session_name
                or f"Live capture (pcap: {path.name})"
            )
            dataset_path = str(path)

        else:
            raise RuntimeError(
                "source_type must be either 'interface' or 'pcap'."
            )

        # Try to persist a session + detections to Postgres.  Live detection
        # still works if the database is unavailable.
        try:
            session = analysis_service.start_analysis(
                user_id=self.user_id,
                dataset_name=dataset_name[:255],
                dataset_path=dataset_path,
            )
            self.session_id = session["id"]
            analysis_service.change_analysis_status(
                self.session_id, "processing"
            )
            self.db_enabled = True
        except Exception as exc:
            self.db_enabled = False
            self._note_error(f"Database persistence disabled: {exc}")

        self._tracker = FlowTracker(
            idle_timeout=self.config.idle_timeout,
            local_ips=self.local_ips,
        )

        try:
            self._capture.start()
        except Exception as exc:
            self.running = False

            if self.db_enabled and self.session_id:
                try:
                    analysis_service.change_analysis_status(
                        self.session_id, "failed"
                    )
                except Exception:
                    pass

            raise RuntimeError(f"Capture failed to start: {exc}") from exc

        if self.db_enabled:
            self._persist_thread = threading.Thread(
                target=self._persist_loop,
                name="live-alert-persist",
                daemon=True,
            )
            self._persist_thread.start()

        with self._lock:
            self.running = True
            self.started_at = datetime.now(timezone.utc)

        self._flusher = threading.Thread(
            target=self._flush_loop,
            name="live-flow-flusher",
            daemon=True,
        )
        self._flusher.start()

    def stop(self) -> None:
        if not self.running:
            return

        self._stop.set()

        if self._capture is not None:
            try:
                self._capture.stop()
            except Exception as exc:
                self._note_error(f"Capture stop error: {exc}")

        if self._flusher is not None:
            self._flusher.join(timeout=3)
            self._flusher = None

        # Flush any flows still open so their verdicts are not lost.
        if self._tracker is not None:
            try:
                remaining = self._tracker.flush_all()
                if remaining:
                    self._process_flows(remaining)
            except Exception as exc:
                self._note_error(f"Final flow flush error: {exc}")

        self._drain_persistence()

        with self._lock:
            total = self.flows
            suspicious = self.suspicious
            normal = max(0, total - suspicious)

        if self.db_enabled and self.session_id:
            try:
                analysis_service.update_analysis_counts(
                    self.session_id, total, normal, suspicious
                )
                analysis_service.change_analysis_status(
                    self.session_id, "completed"
                )
            except Exception as exc:
                self._note_error(f"Database finalisation error: {exc}")

        with self._lock:
            self.running = False
            self.stopped_at = datetime.now(timezone.utc)

    def _drain_persistence(self) -> None:
        if self._persist_thread is None:
            return

        deadline = time.time() + 30

        while (
            self._persist_queue.unfinished_tasks
            and time.time() < deadline
        ):
            time.sleep(0.1)

        self._persist_queue.put(None)
        self._persist_thread.join(timeout=5)
        self._persist_thread = None

    # ------------------------------------------------------------------
    # Packet handling
    # ------------------------------------------------------------------

    def _on_packet(self, packet) -> None:
        with self._lock:
            self.packets += 1
            packet_count = self.packets

        if self._tracker is None:
            return

        try:
            completed = self._tracker.add_packet(packet)
        except Exception as exc:
            self._note_error(f"Flow tracking error: {exc}")
            return

        if completed:
            self._process_flows(completed)

        # Periodically close idle flows from the capture thread as well so
        # low-volume captures still produce results.
        if packet_count % 500 == 0:
            self._flush_idle()

    def _flush_loop(self) -> None:
        while not self._stop.wait(1.0):
            try:
                self._flush_idle()
            except Exception as exc:
                self._note_error(f"Idle flush error: {exc}")

    def _flush_idle(self) -> None:
        if self._tracker is None:
            return

        completed = self._tracker.flush_idle(time.time())

        if completed:
            self._process_flows(completed)

    def _process_flows(self, flows) -> None:
        for features, meta in flows:
            try:
                prediction = self.detector.predict(features)
            except Exception as exc:
                self._note_error(f"Prediction error: {exc}")
                continue

            self._record_event(prediction, meta, features)

    # ------------------------------------------------------------------
    # Event recording + alerting
    # ------------------------------------------------------------------

    def _record_event(self, prediction: dict, meta: dict, features: dict) -> None:
        label = prediction["predicted_label"]
        anomaly = bool(prediction["is_anomaly"])
        severity = severity_for(label, anomaly)
        intrusion = is_intrusion(label, anomaly)
        reason, recommendation = explain(label, anomaly)

        with self._lock:
            self._event_seq += 1

            event = {
                "id": self._event_seq,
                "detected_at": datetime.now(timezone.utc).isoformat(),
                "src_ip": meta["src_ip"],
                "dst_ip": meta["dst_ip"],
                "src_port": meta["src_port"],
                "dst_port": meta["dst_port"],
                "service_port": meta.get("service_port", meta["dst_port"]),
                "protocol": meta["protocol"],
                "service": meta["service"],
                "direction": meta["direction"],
                "predicted_label": label,
                "confidence": prediction["confidence"],
                "anomaly_score": prediction["anomaly_score"],
                "is_anomaly": anomaly,
                "is_intrusion": intrusion,
                "severity": severity,
                "packets": meta["packets"],
                "bytes": meta["bytes"],
                "duration": meta["duration"],
                "reason": reason,
                "recommendation": recommendation,
            }

            self.flows += 1

            if str(label).upper() == "BENIGN":
                self.benign += 1
            else:
                self.attacks += 1

            if anomaly:
                self.anomalies += 1

            if intrusion:
                self.suspicious += 1
                self._vulnerabilities.add(event)

            self._events.append(event)

            # Decide whether this intrusion should create a persisted alert.
            # High/critical findings are always stored; lower-severity ones
            # are de-duplicated per (source, target, port, attack) so a noisy
            # flow does not flood the alerts table.
            persist = intrusion and self.db_enabled and bool(self.session_id)

            if persist:
                severity_value = str(severity or "low").lower()
                dedupe = severity_value in {"low", "medium"}

                if dedupe:
                    key = (
                        event["src_ip"],
                        event["dst_ip"],
                        event["dst_port"],
                        label,
                    )
                    now = time.time()
                    last = self._last_alert.get(key)

                    if (
                        last is not None
                        and now - last < self._alert_cooldown
                    ):
                        persist = False
                    else:
                        self._last_alert[key] = now

        if persist:
            self._persist_queue.put((event, features))

    def _persist_loop(self) -> None:
        while True:
            item = self._persist_queue.get()

            if item is None:
                self._persist_queue.task_done()
                break

            event, features = item

            try:
                label = str(event["predicted_label"])
                attack_type = (
                    label
                    if label.upper() != "BENIGN"
                    else "Unknown Anomaly"
                )

                detection = detection_service.save_detection(
                    session_id=self.session_id,
                    predicted_label=label,
                    source_row_number=None,
                    confidence_score=event["confidence"],
                    anomaly_score=event["anomaly_score"],
                    severity=event["severity"] or "low",
                    record_features=features,
                )

                title = (
                    f"{attack_type} detected: "
                    f"{event['src_ip']} -> {event['dst_ip']}:"
                    f"{event['dst_port']}"
                )

                description = (
                    f"Live flow {event['protocol']} "
                    f"{event['src_ip']}:{event['src_port']} -> "
                    f"{event['dst_ip']}:{event['dst_port']} "
                    f"({event['service']}, {event['direction']}). "
                    f"Verdict: {label} "
                    f"(confidence {event['confidence']:.2%}, "
                    f"anomaly score {event['anomaly_score']:.4f}). "
                    f"{event['reason']} Recommended action: "
                    f"{event['recommendation']}"
                )

                alert_service.create_security_alert(
                    detection_result_id=detection["id"],
                    title=title[:255],
                    description=description,
                    attack_type=attack_type,
                    severity=event["severity"] or "low",
                )

            except Exception as exc:
                with self._lock:
                    self.db_errors += 1
                    self.last_error = f"Alert persistence error: {exc}"
                    self._errors.append(self.last_error)

            finally:
                self._persist_queue.task_done()

    # ------------------------------------------------------------------
    # Reporting
    # ------------------------------------------------------------------

    def _note_error(self, message: str) -> None:
        with self._lock:
            self.last_error = message

            if message not in self._errors:
                self._errors.append(message)

    def status(self) -> dict:
        with self._lock:
            running = self.running
            started_at = self.started_at
            stopped_at = self.stopped_at
            packets = self.packets
            flows = self.flows
            benign = self.benign
            attacks = self.attacks
            anomalies = self.anomalies
            suspicious = self.suspicious
            db_enabled = self.db_enabled
            db_errors = self.db_errors
            last_error = self.last_error
            errors = list(self._errors)
            session_id = self.session_id

        uptime = 0.0

        if started_at is not None:
            end = stopped_at or datetime.now(timezone.utc)
            uptime = max(0.0, (end - started_at).total_seconds())

        return {
            "running": running,
            "user_id": self.user_id,
            "session_id": session_id,
            "source_type": self.config.source_type,
            "interface": self.config.interface,
            "pcap_path": self.config.pcap_path,
            "bpf_filter": self.config.bpf_filter,
            "session_name": self.config.session_name,
            "idle_timeout": self.config.idle_timeout,
            "started_at": started_at.isoformat() if started_at else None,
            "stopped_at": stopped_at.isoformat() if stopped_at else None,
            "uptime_seconds": round(uptime, 1),
            "packets": packets,
            "flows": flows,
            "benign": benign,
            "attacks": attacks,
            "anomalies": anomalies,
            "suspicious": suspicious,
            "open_flows": (
                self._tracker.open_flow_count if self._tracker else 0
            ),
            "db_enabled": db_enabled,
            "db_errors": db_errors,
            "last_error": last_error,
            "errors": errors,
            "local_ips": sorted(self.local_ips),
            "capture": npcap_status(),
            "detector": detector_status(),
        }

    def events(self, limit: int = 200, after_id: int | None = None) -> list[dict]:
        with self._lock:
            items = list(self._events)

        if after_id is not None:
            items = [item for item in items if item["id"] > after_id]

        return items[-max(1, int(limit)):]

    def vulnerabilities(self) -> list[dict]:
        return self._vulnerabilities.snapshot()


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


_MONITORS: dict[int, LiveMonitor] = {}
_REGISTRY_LOCK = threading.Lock()


def _idle_status(user_id: int) -> dict:
    return {
        "running": False,
        "user_id": user_id,
        "session_id": None,
        "packets": 0,
        "flows": 0,
        "benign": 0,
        "attacks": 0,
        "anomalies": 0,
        "suspicious": 0,
        "open_flows": 0,
        "db_enabled": False,
        "db_errors": 0,
        "last_error": None,
        "errors": [],
        "capture": npcap_status(),
        "detector": detector_status(),
    }


def environment() -> dict:
    return {
        "capture": npcap_status(),
        "interfaces": list_interfaces(),
        "detector": detector_status(),
        "pcap_supported": True,
    }


def start_monitoring(user_id: int, payload: dict) -> dict:
    source_type = str(payload.get("source_type") or "interface").lower()

    if source_type not in {"interface", "pcap"}:
        raise HTTPException(
            status_code=400,
            detail="source_type must be 'interface' or 'pcap'.",
        )

    try:
        idle_timeout = float(payload.get("idle_timeout") or 10.0)
    except (TypeError, ValueError):
        idle_timeout = 10.0

    idle_timeout = max(2.0, min(300.0, idle_timeout))

    session_name = payload.get("session_name")
    if session_name is not None:
        session_name = str(session_name).strip()[:255] or None

    config = LiveConfig(
        user_id=user_id,
        source_type=source_type,
        interface=payload.get("interface") or None,
        pcap_path=payload.get("pcap_path") or None,
        bpf_filter=payload.get("bpf_filter") or None,
        idle_timeout=idle_timeout,
        session_name=session_name,
    )

    with _REGISTRY_LOCK:
        existing = _MONITORS.get(user_id)

        if existing is not None and existing.running:
            raise HTTPException(
                status_code=409,
                detail=(
                    "Live monitoring is already running for this user. "
                    "Stop it before starting another capture."
                ),
            )

        monitor = LiveMonitor(config)
        _MONITORS[user_id] = monitor

    try:
        monitor.start()
    except Exception as exc:
        with _REGISTRY_LOCK:
            _MONITORS.pop(user_id, None)

        raise HTTPException(status_code=400, detail=str(exc)) from exc

    return monitor.status()


def stop_monitoring(user_id: int) -> dict:
    with _REGISTRY_LOCK:
        monitor = _MONITORS.get(user_id)

    if monitor is None:
        return _idle_status(user_id)

    monitor.stop()
    return monitor.status()


def get_status(user_id: int) -> dict:
    with _REGISTRY_LOCK:
        monitor = _MONITORS.get(user_id)

    if monitor is None:
        return _idle_status(user_id)

    return monitor.status()


def get_events(
    user_id: int,
    limit: int = 200,
    after_id: int | None = None,
) -> list[dict]:
    with _REGISTRY_LOCK:
        monitor = _MONITORS.get(user_id)

    if monitor is None:
        return []

    return monitor.events(limit=limit, after_id=after_id)


def get_vulnerabilities(user_id: int) -> list[dict]:
    with _REGISTRY_LOCK:
        monitor = _MONITORS.get(user_id)

    if monitor is None:
        return []

    return monitor.vulnerabilities()
