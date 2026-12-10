"""Packet capture back-ends for live intrusion detection.

Two capture modes are supported:

* ``interface`` -- sniff a network interface in real time with Scapy.  On
  Windows this requires Npcap (https://npcap.com) and usually Administrator
  privileges.
* ``pcap`` -- follow a ``.pcap`` file that another tool (Wireshark, tcpdump, a
  remote sensor, ...) keeps appending to.  This works without Npcap because
  Scapy's pure-Python pcap reader is used.
"""

from __future__ import annotations

import os
import socket
import threading
import time
from pathlib import Path

from backend.live.flow_features import PacketInfo


NPCAP_DLL_CANDIDATES = [
    r"C:\Windows\System32\Npcap\wpcap.dll",
    r"C:\Windows\System32\wpcap.dll",
    r"C:\Windows\SysWOW64\Npcap\wpcap.dll",
    r"C:\Program Files\Npcap\wpcap.dll",
]


def npcap_status() -> dict:
    """Report whether Scapy has a working pcap/libpcap provider."""

    available = False
    error = None

    try:
        from scapy.all import conf

        available = bool(
            getattr(conf, "use_pcap", False)
            or getattr(conf, "use_npcap", False)
        )
    except Exception as exc:  # pragma: no cover - depends on host
        error = str(exc)

    wpcap_present = any(os.path.exists(path) for path in NPCAP_DLL_CANDIDATES)

    return {
        "available": available,
        "wpcap_present": wpcap_present,
        "error": error,
        "hint": (
            None
            if available
            else (
                "Live interface capture needs Npcap. Install it from "
                "https://npcap.com/#download (enable 'WinPcap API-compatible "
                "Mode'), restart the backend, and run the backend as "
                "Administrator. PCAP-file mode works without Npcap."
            )
        ),
    }


def list_interfaces() -> list[dict]:
    """Return the capture interfaces known to Scapy."""

    try:
        from scapy.all import conf, get_if_list
    except Exception:
        return []

    interfaces: list[dict] = []
    seen: set[str] = set()

    try:
        for name, iface in conf.ifaces.items():
            if name in seen:
                continue
            seen.add(name)

            description = (
                getattr(iface, "description", None)
                or getattr(iface, "name", None)
                or name
            )

            interfaces.append(
                {
                    "name": name,
                    "description": str(description),
                    "ip": getattr(iface, "ip", None) or None,
                    "mac": getattr(iface, "mac", None) or None,
                    "flags": str(getattr(iface, "flags", "") or ""),
                }
            )
    except Exception:
        pass

    if not interfaces:
        for name in get_if_list():
            interfaces.append(
                {
                    "name": name,
                    "description": name,
                    "ip": None,
                    "mac": None,
                    "flags": "",
                }
            )

    return sorted(
        interfaces,
        key=lambda item: (
            str(item.get("description") or "").lower(),
            str(item.get("name") or "").lower(),
        ),
    )


def local_addresses(interface_name: str | None = None) -> set[str]:
    """Collect IP addresses that belong to this machine."""

    addresses: set[str] = {"127.0.0.1", "::1"}

    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None):
            addresses.add(info[4][0])
    except Exception:
        pass

    if interface_name:
        try:
            from scapy.all import conf

            iface = conf.ifaces.get(interface_name)

            if iface is not None:
                primary = getattr(iface, "ip", None)
                if primary:
                    addresses.add(primary)

                for extra in getattr(iface, "ips", {}) or {}:
                    addresses.add(str(extra))
        except Exception:
            pass

    return addresses


def parse_scapy_packet(packet) -> PacketInfo | None:
    """Convert a Scapy packet into the lightweight representation we need."""

    try:
        from scapy.layers.inet import ICMP, IP, TCP, UDP
        from scapy.layers.inet6 import IPv6
    except Exception:  # pragma: no cover
        return None

    ip_layer = packet.getlayer(IP) or packet.getlayer(IPv6)

    if ip_layer is None:
        return None

    src_ip = str(ip_layer.src)
    dst_ip = str(ip_layer.dst)

    try:
        length = int(len(bytes(ip_layer)))
    except Exception:
        length = int(getattr(ip_layer, "len", 0) or 0)

    if length <= 0:
        return None

    timestamp = float(getattr(packet, "time", time.time()))

    if packet.haslayer(TCP):
        tcp = packet[TCP]
        header_len = int(getattr(tcp, "dataofs", 5) or 5) * 4

        try:
            payload_len = int(len(bytes(tcp.payload)))
        except Exception:
            payload_len = 0

        return PacketInfo(
            ts=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(tcp.sport),
            dst_port=int(tcp.dport),
            protocol="TCP",
            length=length,
            payload_len=payload_len,
            header_len=header_len,
            tcp_header_len=header_len,
            window=int(getattr(tcp, "window", 0) or 0),
            flags=int(getattr(tcp, "flags", 0) or 0),
        )

    if packet.haslayer(UDP):
        udp = packet[UDP]

        try:
            payload_len = int(len(bytes(udp.payload)))
        except Exception:
            payload_len = 0

        return PacketInfo(
            ts=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=int(udp.sport),
            dst_port=int(udp.dport),
            protocol="UDP",
            length=length,
            payload_len=payload_len,
            header_len=8,
            tcp_header_len=0,
            window=0,
            flags=0,
        )

    if packet.haslayer(ICMP):
        icmp = packet[ICMP]

        try:
            payload_len = int(len(bytes(icmp.payload)))
        except Exception:
            payload_len = 0

        return PacketInfo(
            ts=timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=0,
            dst_port=0,
            protocol="ICMP",
            length=length,
            payload_len=payload_len,
            header_len=8,
            tcp_header_len=0,
            window=0,
            flags=0,
        )

    return None


class InterfaceCapture:
    """Sniff a live interface in a background Scapy thread."""

    def __init__(
        self,
        interface: str | None,
        bpf_filter: str | None,
        on_packet,
        on_error,
    ):
        self.interface = interface or None
        self.bpf_filter = (bpf_filter or "").strip() or None
        self.on_packet = on_packet
        self.on_error = on_error

        self._sniffer = None
        self._thread = None
        self._stop = threading.Event()

    def start(self) -> None:
        status = npcap_status()

        if not status["available"]:
            raise RuntimeError(status["hint"])

        from scapy.all import AsyncSniffer

        kwargs = {
            "iface": self.interface,
            "prn": self._handle_packet,
            "store": False,
        }

        if self.bpf_filter:
            kwargs["filter"] = self.bpf_filter

        self._sniffer = AsyncSniffer(**kwargs)
        self._sniffer.start()

    def _handle_packet(self, packet) -> None:
        if self._stop.is_set():
            return

        try:
            info = parse_scapy_packet(packet)
            if info is not None:
                self.on_packet(info)
        except Exception as exc:  # pragma: no cover - defensive
            self.on_error(f"Packet parsing error: {exc}")

    def stop(self) -> None:
        self._stop.set()

        if self._sniffer is not None:
            try:
                self._sniffer.stop()
            except Exception as exc:  # pragma: no cover - defensive
                self.on_error(f"Capture stop error: {exc}")
            finally:
                self._sniffer = None


class PcapTailCapture:
    """Follow a growing pcap file and emit newly appended packets."""

    def __init__(
        self,
        path: str,
        on_packet,
        on_error,
        poll_interval: float = 0.5,
        from_start: bool = True,
    ):
        self.path = Path(path).expanduser()
        self.on_packet = on_packet
        self.on_error = on_error
        self.poll_interval = float(poll_interval)
        self.from_start = bool(from_start)

        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if not self.path.exists():
            raise FileNotFoundError(
                f"PCAP file not found: {self.path}"
            )

        self._thread = threading.Thread(
            target=self._run,
            name="live-pcap-tail",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

        if self._thread is not None:
            self._thread.join(timeout=3)
            self._thread = None

    def _run(self) -> None:
        from scapy.utils import PcapReader

        try:
            with open(self.path, "rb") as handle:
                magic = handle.read(4)
        except OSError:
            magic = b""

        if magic == b"\x0a\x0d\x0d\x0a":
            self._run_pcapng()
            return

        # For classic pcap we track a byte offset so each poll only reads
        # newly appended records instead of re-scanning the whole file.
        offset = 0
        last_size = -1

        if not self.from_start:
            try:
                offset = self.path.stat().st_size
                last_size = offset
            except OSError:
                offset = 0
                last_size = -1

        while not self._stop.is_set():
            try:
                if not self.path.exists():
                    self._stop.wait(self.poll_interval)
                    continue

                size = self.path.stat().st_size

                if size < last_size:
                    # File was truncated or rotated: start again.
                    offset = 0
                    last_size = -1

                if size > last_size and size > 0:
                    reader = PcapReader(str(self.path))
                    failed = False

                    try:
                        if offset > 0:
                            reader.f.seek(offset)
                        else:
                            offset = reader.f.tell()

                        while not self._stop.is_set():
                            try:
                                item = next(reader)
                            except StopIteration:
                                break
                            except Exception as exc:
                                # A partially written trailing record is
                                # expected while the writer is appending.
                                self.on_error(f"PCAP tail warning: {exc}")
                                failed = True
                                break

                            packet = (
                                item[0] if isinstance(item, tuple) else item
                            )
                            offset = reader.f.tell()

                            try:
                                info = parse_scapy_packet(packet)
                            except Exception as exc:  # pragma: no cover
                                self.on_error(
                                    f"Packet parsing error: {exc}"
                                )
                                continue

                            if info is not None:
                                self.on_packet(info)
                    finally:
                        try:
                            reader.close()
                        except Exception:
                            pass

                    if not failed:
                        last_size = size

            except FileNotFoundError:
                pass
            except Exception as exc:
                self.on_error(f"PCAP tail warning: {exc}")

            self._stop.wait(self.poll_interval)

    def _run_pcapng(self) -> None:
        from scapy.utils import PcapNgReader

        index = 0
        last_size = -1

        while not self._stop.is_set():
            try:
                size = self.path.stat().st_size

                if size < last_size:
                    index = 0
                    last_size = -1

                if size > last_size and size > 0:
                    reader = PcapNgReader(str(self.path))

                    try:
                        for position, item in enumerate(reader):
                            if self._stop.is_set():
                                break

                            if position < index:
                                continue

                            packet = (
                                item[0] if isinstance(item, tuple) else item
                            )
                            index = position + 1

                            try:
                                info = parse_scapy_packet(packet)
                            except Exception as exc:  # pragma: no cover
                                self.on_error(
                                    f"Packet parsing error: {exc}"
                                )
                                continue

                            if info is not None:
                                self.on_packet(info)
                    finally:
                        try:
                            reader.close()
                        except Exception:
                            pass

                    last_size = size

            except FileNotFoundError:
                pass
            except Exception as exc:
                self.on_error(f"PCAP tail warning: {exc}")

            self._stop.wait(self.poll_interval)
