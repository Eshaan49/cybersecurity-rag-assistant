"""A process-wide cap on Gemini calls, so a public demo cannot burn the API quota."""

from collections import deque
import threading
import time


class GenerationLimiter:
    """Sliding one-minute window shared by all callers.

    It is deliberately global. Client IPs behind a hosting proxy come from a
    header that callers can forge, so a per-IP limit would be easy to bypass.
    """

    def __init__(self, per_minute, clock=time.monotonic):
        self._per_minute = per_minute
        self._clock = clock
        self._calls = deque()
        self._lock = threading.Lock()

    def allow(self):
        with self._lock:
            now = self._clock()
            while self._calls and now - self._calls[0] >= 60:
                self._calls.popleft()
            if len(self._calls) >= self._per_minute:
                return False
            self._calls.append(now)
            return True
