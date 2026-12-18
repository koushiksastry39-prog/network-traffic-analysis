"""Central configuration for the Network Traffic Analysis project.

Every value can be overridden with an environment variable, so you never have
to edit the code to change the port or the memory limit.
"""
import os

BASE_DIR = os.path.abspath(os.path.dirname(__file__))

# The dashboard shows captured traffic, so it only listens on this computer
# by default. Do NOT change HOST to 0.0.0.0 on a network you do not control.
HOST = os.environ.get("NTA_HOST", "127.0.0.1")
PORT = int(os.environ.get("NTA_PORT", "5000"))
DEBUG = False  # Flask's debug reloader would start the capture code twice.

# Maximum number of packets kept in memory (oldest are dropped first).
MAX_PACKETS = int(os.environ.get("NTA_MAX_PACKETS", "20000"))

SAMPLE_DATA_PATH = os.path.join(BASE_DIR, "sample_data", "sample_packets.json")
SCREENSHOT_DIR = os.path.join(BASE_DIR, "static", "images")

# Sample-data replay speed (packets per second) when "Sample data" mode is used.
SAMPLE_REPLAY_RATE = 4

# API paging limits.
API_DEFAULT_LIMIT = 500
API_MAX_LIMIT = 2000
RECENT_PACKETS_LIMIT = 15

# Host names the web server accepts in the "Host:" header (protects against
# DNS-rebinding attacks from web pages opened in the same browser).
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "::1", HOST}
