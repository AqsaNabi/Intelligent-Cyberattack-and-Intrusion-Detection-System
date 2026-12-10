"""Risk, severity and remediation mapping for live detections."""

from __future__ import annotations

SEVERITY_RANK = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}

# Ports commonly abused / worth extra attention when they appear in attacks.
SENSITIVE_PORTS = {
    21: "FTP (plaintext credentials)",
    22: "SSH (remote administration)",
    23: "Telnet (plaintext remote access)",
    25: "SMTP (mail relay abuse)",
    53: "DNS (amplification / tunneling)",
    135: "MS-RPC (Windows remote services)",
    139: "NetBIOS (legacy file sharing)",
    445: "SMB (ransomware / lateral movement)",
    1433: "MSSQL (database exposure)",
    3306: "MySQL (database exposure)",
    3389: "RDP (remote desktop exposure)",
    5432: "PostgreSQL (database exposure)",
    5900: "VNC (remote desktop exposure)",
    6379: "Redis (often unauthenticated)",
    27017: "MongoDB (often unauthenticated)",
}


def is_intrusion(predicted_label: str, is_anomaly: bool) -> bool:
    return str(predicted_label).upper() != "BENIGN" or bool(is_anomaly)


def severity_for(predicted_label: str, is_anomaly: bool) -> str | None:
    """Map a model prediction to an alert severity."""

    label = str(predicted_label)

    if label.upper() == "BENIGN":
        return "medium" if is_anomaly else None

    if label == "Bot":
        return "critical"

    if label == "PortScan":
        return "medium"

    # Every other modelled attack category is treated as high severity.
    return "high"


def explain(predicted_label: str, is_anomaly: bool) -> tuple[str, str]:
    """Return a human explanation and a remediation recommendation."""

    label = str(predicted_label)
    upper = label.upper()

    if upper == "BENIGN":
        if is_anomaly:
            return (
                "Traffic is statistically unusual but does not match a known "
                "attack signature.",
                "Capture more context around the affected host/service, "
                "verify the process generating the traffic, and review "
                "firewall logs before taking disruptive action.",
            )
        return ("Normal traffic.", "No action required.")

    if label == "Bot":
        return (
            "The host appears to be infected and communicating with a "
            "command-and-control or botnet peer.",
            "Isolate the host from the network, run endpoint malware scans, "
            "capture the process/connection details, and rotate credentials.",
        )

    if label == "PortScan":
        return (
            "A host is enumerating services and looking for reachable ports.",
            "Close unused ports, restrict management interfaces to trusted "
            "networks, enable rate limiting, and block the scanning source.",
        )

    if label == "DDoS" or label.startswith("DoS"):
        return (
            "Attack traffic is attempting to exhaust service resources "
            "(bandwidth, connections, or request handling).",
            "Enable rate limiting and DDoS protection, block the offending "
            "sources at the edge, tune timeouts, and scale the targeted "
            "service if needed.",
        )

    if "Patator" in label:
        return (
            "Repeated authentication attempts suggest a credential "
            "brute-force attack against a remote-access service.",
            "Enforce strong passwords and MFA, lock out repeated failures, "
            "restrict the service by IP, and review authentication logs.",
        )

    if "Brute" in label or "Web Attack" in label:
        return (
            "Web application traffic matches an injection or brute-force "
            "pattern against the web service.",
            "Review web server and WAF logs, validate input handling, "
            "enforce account lockout/rate limits, and patch the affected "
            "application.",
        )

    return (
        f"Traffic matches the modelled attack category '{label}'.",
        "Review the affected host/service, confirm the finding, and apply "
        "the relevant firewall or patching controls.",
    )


def port_risk_note(port: int | None) -> str | None:
    if port is None:
        return None

    return SENSITIVE_PORTS.get(int(port))
