"""Background job execution with a hard cap on concurrently running scans."""
from __future__ import annotations

import logging
import threading
from concurrent.futures import ThreadPoolExecutor

log = logging.getLogger("netguard.jobs")


class TooManyJobsError(RuntimeError):
    pass


class JobManager:
    def __init__(self, max_concurrent: int):
        self.max_concurrent = max_concurrent
        self._pool = ThreadPoolExecutor(max_workers=max_concurrent, thread_name_prefix="scan-job")
        self._lock = threading.Lock()
        self._active = 0

    @property
    def active(self) -> int:
        with self._lock:
            return self._active

    def submit(self, fn, *args, **kwargs) -> None:
        with self._lock:
            if self._active >= self.max_concurrent:
                raise TooManyJobsError("Another scan is already running. Wait for it to finish.")
            self._active += 1

        def runner():
            try:
                fn(*args, **kwargs)
            except Exception:  # the job function records its own failure; this is a last resort
                log.exception("Unhandled error in background job")
            finally:
                with self._lock:
                    self._active -= 1

        self._pool.submit(runner)

    def shutdown(self) -> None:
        self._pool.shutdown(wait=False, cancel_futures=False)
