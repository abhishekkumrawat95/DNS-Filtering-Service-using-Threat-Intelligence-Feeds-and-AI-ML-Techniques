from __future__ import annotations

import ctypes
import logging
import os
import subprocess
import sys
from abc import ABC, abstractmethod
from typing import List, Optional, Tuple

logger = logging.getLogger("windows.executor")


class WindowsCommandExecutor(ABC):

    @abstractmethod
    def execute(self, cmd: List[str], timeout: float = 15.0) -> Tuple[int, str, str]:
        pass

    @abstractmethod
    def is_admin(self) -> bool:
        pass


class SubprocessExecutor(WindowsCommandExecutor):

    def __init__(self, admin_override: Optional[bool] = None) -> None:
        self._admin_override = admin_override

    def is_admin(self) -> bool:
        if self._admin_override is not None:
            return self._admin_override
        if sys.platform != "win32":
            return os.geteuid() == 0 if hasattr(os, "geteuid") else False
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception as exc:
            logger.debug(f"Failed to check admin status via shell32: {exc}")
            return False

    def execute(self, cmd: List[str], timeout: float = 15.0) -> Tuple[int, str, str]:
        creationflags = 0
        if sys.platform == "win32":
            creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                timeout=timeout,
                creationflags=creationflags,
                text=False,
            )
            stdout = self._decode_output(proc.stdout)
            stderr = self._decode_output(proc.stderr)
            return proc.returncode, stdout, stderr
        except subprocess.TimeoutExpired as exc:
            logger.error(f"Command timed out after {timeout}s: {' '.join(cmd)}")
            stdout = self._decode_output(exc.stdout) if exc.stdout else ""
            stderr = self._decode_output(exc.stderr) if exc.stderr else "Command timed out"
            return -1, stdout, stderr
        except Exception as exc:
            logger.error(f"Command execution error: {exc}")
            return -1, "", str(exc)

    def _decode_output(self, data: Optional[bytes]) -> str:
        if not data:
            return ""
        for encoding in ("utf-8", "cp1252", "cp437", "latin1"):
            try:
                return data.decode(encoding)
            except UnicodeDecodeError:
                continue
        return data.decode("utf-8", errors="replace")
