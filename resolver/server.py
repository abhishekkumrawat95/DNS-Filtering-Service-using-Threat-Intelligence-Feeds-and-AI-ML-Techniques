from __future__ import annotations

import logging
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from typing import Optional, Tuple

import dns.message

from resolver.pipeline import ResolutionPipeline

logger = logging.getLogger(__name__)


class DNSServer:

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 5354,
        pipeline: Optional[ResolutionPipeline] = None,
        max_workers: int = 32,
    ) -> None:
        self.host = host
        self.port = port
        self.pipeline = pipeline if pipeline is not None else ResolutionPipeline()
        self.max_workers = max_workers
        self._pool: Optional[ThreadPoolExecutor] = None
        self._sock: Optional[socket.socket] = None
        self._thread: Optional[threading.Thread] = None
        self._running = threading.Event()
        self._send_lock = threading.Lock()

    def start(self, block: bool = False) -> None:
        self._pool = ThreadPoolExecutor(max_workers=self.max_workers, thread_name_prefix="DNSServerWorker")
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self.port = self._sock.getsockname()[1]
        self._sock.settimeout(0.2)
        self._running.set()

        logger.info(f"DNS Server listening on UDP {self.host}:{self.port} (worker pool: {self.max_workers})")

        if block:
            self._serve()
        else:
            self._thread = threading.Thread(target=self._serve, name="DNSServerThread", daemon=True)
            self._thread.start()

    def _handle_request(self, data: bytes, addr: Tuple[str, int]) -> None:
        client_ip = addr[0]
        try:
            query = dns.message.from_wire(data)
            decision = self.pipeline.resolve(query, client_ip=client_ip)
            wire_resp = decision.response.to_wire()
            if self._sock and self._running.is_set():
                with self._send_lock:
                    self._sock.sendto(wire_resp, addr)
        except (ConnectionResetError, BrokenPipeError):
            pass
        except OSError as exc:
            err = getattr(exc, "winerror", getattr(exc, "errno", None))
            if err in (10054, 10053, 10052):
                pass
            else:
                logger.debug(f"Transient socket send error to {addr}: {exc}")
        except Exception as exc:
            logger.error(f"Error handling query from {addr}: {exc}", exc_info=True)

    def _serve(self) -> None:
        while self._running.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except (socket.timeout, BlockingIOError):
                continue
            except ConnectionResetError:
                continue
            except OSError as exc:
                if not self._running.is_set():
                    break
                err = getattr(exc, "winerror", getattr(exc, "errno", None))
                if err in (10054, 10053, 10052):
                    continue
                logger.warning(f"UDP recvfrom encountered non-fatal error: {exc}")
                continue

            if not data:
                continue

            if self._pool and self._running.is_set():
                try:
                    self._pool.submit(self._handle_request, data, addr)
                except Exception as exc:
                    logger.error(f"Failed to submit DNS worker task: {exc}")

    def stop(self) -> None:
        self._running.clear()
        if self._thread and self._thread.is_alive():
            try:
                wake_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                wake_sock.sendto(b"", (self.host, self.port))
                wake_sock.close()
            except Exception:
                pass
            self._thread.join(timeout=1.0)
            self._thread = None
        if self._sock:
            try:
                self._sock.close()
            except Exception:
                pass
            self._sock = None
        if self._pool:
            try:
                self._pool.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass
            self._pool = None
        logger.info("DNS Server stopped.")

    @property
    def is_running(self) -> bool:
        return self._running.is_set()
