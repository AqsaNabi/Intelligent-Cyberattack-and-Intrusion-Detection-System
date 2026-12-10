# Live Intrusion Detection

This module adds a **live** detection path alongside the existing CSV workflow.
It captures raw packets, rebuilds bidirectional network flows, computes the same
77 CIC-IDS2017 features the trained models expect, and scores each flow with:

- **Random Forest** — names the attack type (DDoS, PortScan, Bot, Patator, …).
- **Isolation Forest** — flags traffic that looks unusual even when it does not
  match a known attack class.

When an intrusion is detected the backend:

1. Stores a `detection_results` row.
2. Generates a `security_alerts` alert (with severity and recommendation).
3. Updates a **vulnerable assets** view that groups findings by destination
   host / port / service and explains what is exposed.

The Streamlit page **Live Monitoring** shows events, metrics, attack summary and
the vulnerable-asset list, refreshed every two seconds.

---

## 1. Backend prerequisites (already installed in `backend/myenv`)

```powershell
cd backend
myenv\Scripts\activate
pip install -r requirements.txt
# scapy is now included; installs into backend\myenv
```

`scapy` is a Python package. Real **interface sniffing on Windows also needs
Npcap**, which is an OS driver, not a pip package.

### Install Npcap (required only for live interface capture)

1. Download from <https://npcap.com/#download>.
2. Run the installer **as Administrator**.
3. Tick **"Install Npcap in WinPcap API-compatible Mode"**.
4. Restart the backend.
5. Run the backend terminal **as Administrator** (packet capture needs it).

Verify:

```powershell
backend\myenv\Scripts\python.exe -c "from scapy.all import conf; print(conf.use_pcap)"
```

`True` means interface capture is ready. If it prints `False`, Npcap is missing
or the backend was not restarted. **PCAP-file mode works without Npcap.**

### Frontend prerequisites (already installed in `frontend/myenv`)

```powershell
cd frontend
myenv\Scripts\activate
pip install -r requirements.txt
```

---

## 2. Run the application

Backend (from the project root, in an **Administrator** terminal for live sniffing):

```powershell
backend\myenv\Scripts\activate
uvicorn backend.main:app --reload
```

Frontend (from the `frontend` folder):

```powershell
frontend\myenv\Scripts\activate
cd frontend
streamlit run app.py
```

Then open the app, log in, and choose **Live Monitoring** in the sidebar.

---

## 3. Capture modes

### A. Network interface (live sniffing)

- Choose the interface connected to the network you want to monitor.
- Optional **BPF filter**, e.g. `tcp or udp`, `port 80`, `not port 22`.
- Requires Npcap + Administrator.

### B. PCAP file (follow a growing file)

- Point the backend at a `.pcap` file that another tool keeps appending to
  (Wireshark, `tcpdump -w`, a remote sensor, etc.).
- The backend passes newly appended packets through the same flow pipeline.
- Works without Npcap.
- Tailing works best with classic `.pcap`. `.pcapng` files are read but
  incremental appends may not be picked up reliably.

### Flow timeout

A connection is scored after it has been inactive for the configured
**flow idle timeout** (2–60 s, default 10 s). A lower value gives faster
verdicts; a higher value collects more context. Flows are also closed when they
exceed the internal active timeout or when monitoring stops.

---

## 4. What the results mean

- **Intrusion** = Random Forest label is not `BENIGN`, **or** Isolation Forest
  marks the flow as anomalous.
- **Severity**: `Bot` → critical; DDoS/DoS/Brute-force/Web attacks → high;
  `PortScan` and anomaly-only traffic → medium/low.
- **Vulnerable assets** group events by asset IP + port:
  - Inbound traffic targets the local destination host/service.
  - Outbound traffic can indicate the local host is compromised (e.g. Bot).
  - Sensitive ports (SSH, RDP, SMB, databases, …) get an extra exposure note.
- Each vulnerability row includes a **reason** and a **recommended action**.

---

## 5. Notes / limitations

- Live feature values approximate CICFlowMeter. Bulk-transfer features that
  CICFlowMeter derives over long observations are reported as `0`; everything
  else (durations, lengths, IATs, flags, windows, active/idle) is computed live.
- Models were trained on CIC-IDS2017; real-world accuracy depends on your
  network's traffic profile. Treat verdicts as signals, not proof.
- One live capture runs per logged-in user at a time.
- If Postgres is unreachable, live detection still works and the UI shows that
  alerts are not being persisted.
- **Only capture traffic on networks you own or are authorized to monitor.**
