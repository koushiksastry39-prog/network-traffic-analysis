"""Capture manager: owns the packet store and the capture / replay threads.

* Live capture uses Scapy's ``AsyncSniffer`` - it runs in its own thread, so
  Flask requests are never blocked.
* Sample mode replays packets from ``sample_data/sample_packets.json`` and
  needs neither Npcap nor Administrator rights.
* All shared state is guarded by one lock. Every start gets a new *session*
  number; callbacks from an older session are ignored, which prevents
  duplicate or late packets after Stop/Start.
"""
import json
import os
import threading
import time
from collections import OrderedDict, deque

from .parser import format_time, parse_packet


class CaptureError(Exception):
    """A problem the user can fix (permissions, missing driver, bad input)."""


# ---- environment helpers ---------------------------------------------------
def is_admin():
    """True when the process has Administrator (Windows) / root rights."""
    try:
        if os.name == "nt":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def scapy_available():
    try:
        import scapy  # noqa: F401
        return True
    except ImportError:
        return False


def list_interfaces():
    """Network interfaces Scapy can see: [{name, description, ip}]."""
    try:
        from scapy.config import conf
    except ImportError:
        return []
    found, seen = [], set()
    try:
        for iface in list(conf.ifaces.values()):
            name = getattr(iface, "name", None)
            if not name or name in seen:
                continue
            seen.add(name)
            found.append({"name": name,
                          "description": getattr(iface, "description", "") or "",
                          "ip": getattr(iface, "ip", "") or ""})
    except Exception:
        pass
    return found


def friendly_error(exc):
    """Translate low-level capture errors into advice a student can act on."""
    message = str(exc)
    low = message.lower()
    if (isinstance(exc, PermissionError) or "permission" in low
            or "operation not permitted" in low or "access is denied" in low):
        return ("Permission denied. Close this program, open Command Prompt / PowerShell "
                "as Administrator (Linux/macOS: use sudo) and run it again.")
    if any(word in low for word in ("winpcap", "npcap", "libpcap", "layer 2", "wpcap")):
        return ("Npcap (the Windows packet-capture driver) was not found. Install Npcap "
                "from https://npcap.com and tick 'WinPcap API-compatible Mode', "
                "then restart the app.")
    if any(word in low for word in ("no such device", "unknown interface", "not found",
                                    "does not exist", "invalid interface")):
        return "The selected network interface is not available: %s" % message
    return "Could not start capture: %s" % message


def load_sample_packets(path):
    """Read and validate the sample summaries, ordered by time."""
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        raise CaptureError("Sample data could not be read (%s). "
                           "Run: python sample_data/generate_sample_data.py" % exc)
    if not isinstance(data, list) or not data:
        raise CaptureError("Sample data file is empty or invalid.")
    for item in data:
        if not isinstance(item, dict) or not {"timestamp", "protocol", "length"} <= set(item):
            raise CaptureError("Sample data file has an invalid packet entry.")
    return sorted(data, key=lambda p: p["timestamp"])


# ---- manager ---------------------------------------------------------------
class CaptureManager:
    def __init__(self, max_packets=20000, ignore_port=None):
        self._lock = threading.RLock()
        self.max_packets = max_packets
        self.ignore_port = ignore_port          # the Flask port: skip our own traffic
        self._session = 0
        self._running = False
        self._mode = None                       # "live" | "sample" | None
        self._interface = None
        self._error = None
        self._sniffer = None
        self._replay_thread = None
        self._stop_event = None
        self._started_at = None
        self._reset_data()

    # -- data ---------------------------------------------------------------
    def _reset_data(self):
        self._packets = OrderedDict()           # id -> summary (oldest first)
        self._raw = deque(maxlen=self.max_packets)
        self._next_id = 1
        self._total_seen = 0
        self._parse_errors = 0

    def _add_locked(self, summary, raw=None):
        summary["id"] = self._next_id
        self._next_id += 1
        self._total_seen += 1
        self._packets[summary["id"]] = summary
        if raw is not None:
            self._raw.append(raw)
        while len(self._packets) > self.max_packets:
            self._packets.popitem(last=False)

    def clear(self):
        with self._lock:
            self._reset_data()
            self._error = None

    def get_since(self, since_id=0):
        """Return ``(packets with id > since_id, newest id)`` atomically."""
        with self._lock:
            newest = self._next_id - 1
            if since_id <= 0:
                return list(self._packets.values()), newest
            fresh = []
            for packet in reversed(self._packets.values()):
                if packet["id"] <= since_id:
                    break
                fresh.append(packet)
            fresh.reverse()
            return fresh, newest

    def get_packet(self, packet_id):
        with self._lock:
            return self._packets.get(packet_id)

    def all_packets(self):
        with self._lock:
            return list(self._packets.values())

    def raw_packets(self):
        with self._lock:
            return list(self._raw)

    @property
    def has_raw(self):
        with self._lock:
            return bool(self._raw)

    @property
    def mode(self):
        return self._mode

    @property
    def total_seen(self):
        return self._total_seen

    # -- status -------------------------------------------------------------
    def status(self):
        with self._lock:
            self._check_sniffer_alive()
            if self._running:
                state = "capturing" if self._mode == "live" else "replaying"
            else:
                state = "idle"
            return {
                "state": state, "running": self._running, "mode": self._mode,
                "interface": self._interface, "packet_count": self._total_seen,
                "retained": len(self._packets), "max_packets": self.max_packets,
                "started_at": self._started_at, "error": self._error,
                "parse_errors": self._parse_errors, "has_pcap": bool(self._raw),
                "scapy_available": scapy_available(), "is_admin": is_admin(),
            }

    def _check_sniffer_alive(self):
        thread = getattr(self._sniffer, "thread", None)
        if self._running and self._mode == "live" and thread is not None and not thread.is_alive():
            self._running = False
            self._error = self._error or "The capture thread stopped unexpectedly."

    # -- live capture ---------------------------------------------------------
    def start_live(self, interface=None):
        with self._lock:
            if self._running:
                raise CaptureError("A capture is already running. Stop it first.")
        try:
            from scapy.sendrecv import AsyncSniffer, sniff
        except ImportError:
            raise CaptureError("Scapy is not installed. Run: pip install scapy "
                               "(or use Sample data mode).")
        kwargs = {"iface": interface} if interface else {}
        # Pre-flight: a 0.5 s capture on the calling thread raises permission /
        # driver / interface errors immediately so we can report them properly.
        try:
            sniff(count=1, timeout=0.5, store=False, **kwargs)
        except Exception as exc:
            self._error = friendly_error(exc)
            raise CaptureError(self._error)

        with self._lock:
            if self._running:
                raise CaptureError("A capture is already running. Stop it first.")
            self._reset_data()
            self._session += 1
            session = self._session
            sniffer = AsyncSniffer(prn=lambda pkt, s=session: self._on_packet(s, pkt),
                                   store=False, **kwargs)
            try:
                sniffer.start()
            except Exception as exc:
                self._error = friendly_error(exc)
                raise CaptureError(self._error)
            self._sniffer = sniffer
            self._mode, self._interface = "live", interface or "default"
            self._running, self._error = True, None
            self._started_at = time.time()

    def _on_packet(self, session, pkt):
        """Called by Scapy's thread for each packet."""
        if not self._running or session != self._session:
            return
        try:
            summary = parse_packet(pkt)
        except Exception:
            with self._lock:
                self._parse_errors += 1
            return
        if self._is_own_traffic(summary):
            return
        with self._lock:
            if self._running and session == self._session:
                self._add_locked(summary, raw=pkt)

    def _is_own_traffic(self, summary):
        loopback = ("127.0.0.1", "::1")
        return (self.ignore_port is not None
                and summary.get("src_ip") in loopback and summary.get("dst_ip") in loopback
                and self.ignore_port in (summary.get("src_port"), summary.get("dst_port")))

    # -- sample data ----------------------------------------------------------
    def start_sample(self, path, rate=15):
        """Replay sample packets one by one so the dashboard moves like a live capture."""
        packets = load_sample_packets(path)
        with self._lock:
            if self._running:
                raise CaptureError("A capture is already running. Stop it first.")
            self._reset_data()
            self._session += 1
            session = self._session
            self._stop_event = threading.Event()
            self._mode, self._interface = "sample", "sample data"
            self._running, self._error = True, None
            self._started_at = time.time()
            thread = threading.Thread(target=self._replay, name="sample-replay", daemon=True,
                                      args=(session, packets, max(1, rate), self._stop_event))
            self._replay_thread = thread
        thread.start()

    def _replay(self, session, packets, rate, stop_event):
        for item in packets:
            if stop_event.wait(1.0 / rate):
                return
            summary = dict(item)
            summary["timestamp"] = time.time()           # re-stamp: "captured now"
            summary["time"] = format_time(summary["timestamp"])
            with self._lock:
                if session != self._session or not self._running:
                    return
                self._add_locked(summary)
        with self._lock:                                  # replay finished
            if session == self._session:
                self._running = False

    def load_sample(self, path):
        """Load every sample packet at once (original timestamps kept)."""
        packets = load_sample_packets(path)
        with self._lock:
            if self._running:
                raise CaptureError("A capture is running. Stop it first.")
            self._reset_data()
            self._session += 1
            self._mode, self._interface = "sample", "sample data"
            self._error, self._started_at = None, time.time()
            for item in packets:
                self._add_locked(dict(item))

    # -- stop -----------------------------------------------------------------
    def stop(self):
        """Stop capture or replay. Safe to call when nothing is running."""
        with self._lock:
            sniffer, thread, event = self._sniffer, self._replay_thread, self._stop_event
            self._running = False
            self._sniffer = self._replay_thread = self._stop_event = None
        # Joining happens OUTSIDE the lock: capture callbacks need the lock.
        if event is not None:
            event.set()
        if sniffer is not None:
            try:
                sniffer.stop()
            except Exception:
                pass          # "Not running" - the sniffer had already ended
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=2)
