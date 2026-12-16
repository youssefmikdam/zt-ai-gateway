import os
import sys

sys.path.insert(0, os.path.dirname(__file__))
os.environ.setdefault("JWT_SECRET", "dev-only-secret")
os.environ.setdefault("SESSION_DB_PATH", "/tmp/test_proxy_sessions.db")
