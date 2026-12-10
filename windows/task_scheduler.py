from __future__ import annotations

import os
from pathlib import Path
from typing import List, Optional, Tuple, TYPE_CHECKING

if TYPE_CHECKING:
    from windows.executor import WindowsCommandExecutor

TASK_NAME = "DNSFilterStartupRecovery"
DEFAULT_TIMEOUT = "PT2M"


def build_schtasks_create_command(
    executable_path: str,
    task_name: str = TASK_NAME,
    arguments: str = "--no-probe",
    run_as_user: str = r"NT AUTHORITY\SYSTEM",
    timeout: str = DEFAULT_TIMEOUT,
) -> List[str]:
    clean_path = os.path.normpath(str(executable_path).strip().strip('"'))

    if arguments:
        tr_command = f'"{clean_path}" {arguments}'
    else:
        tr_command = f'"{clean_path}"'

    return [
        "schtasks.exe",
        "/Create",
        "/TN",
        task_name,
        "/TR",
        tr_command,
        "/SC",
        "ONSTART",
        "/RU",
        run_as_user,
        "/RL",
        "HIGHEST",
        "/F",
    ]


def build_schtasks_delete_command(task_name: str = TASK_NAME) -> List[str]:
    return ["schtasks.exe", "/Delete", "/TN", task_name, "/F"]


def check_recovery_task_exists(
    task_name: str = TASK_NAME,
    executor: Optional[WindowsCommandExecutor] = None,
) -> bool:
    cmd = ["schtasks.exe", "/Query", "/TN", task_name]
    if executor is not None:
        ret, _, _ = executor.execute(cmd)
        return ret == 0

    import subprocess
    try:
        ret = subprocess.run(cmd, capture_output=True, check=False).returncode
        return ret == 0
    except Exception:
        return False


def register_boot_recovery_task(
    executable_path: str,
    task_name: str = TASK_NAME,
    arguments: str = "--no-probe",
    run_as_user: str = r"NT AUTHORITY\SYSTEM",
    timeout: str = DEFAULT_TIMEOUT,
    executor: Optional[WindowsCommandExecutor] = None,
) -> Tuple[bool, str]:
    cmd = build_schtasks_create_command(
        executable_path=executable_path,
        task_name=task_name,
        arguments=arguments,
        run_as_user=run_as_user,
        timeout=timeout,
    )
    if executor is not None:
        ret, stdout, stderr = executor.execute(cmd)
        return (ret == 0, (stdout or stderr or "").strip())

    import subprocess
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return (p.returncode == 0, (p.stdout or p.stderr or "").strip())
    except Exception as exc:
        return (False, str(exc))


def remove_boot_recovery_task(
    task_name: str = TASK_NAME,
    executor: Optional[WindowsCommandExecutor] = None,
) -> Tuple[bool, str]:
    cmd = build_schtasks_delete_command(task_name=task_name)
    if executor is not None:
        ret, stdout, stderr = executor.execute(cmd)
        return (ret == 0, (stdout or stderr or "").strip())

    import subprocess
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, check=False)
        return (p.returncode == 0, (p.stdout or p.stderr or "").strip())
    except Exception as exc:
        return (False, str(exc))


def generate_task_xml(
    executable_path: str,
    arguments: str = "--no-probe",
    description: str = "Restores verified DNS configuration if Windows rebooted during active protection",
    timeout: str = DEFAULT_TIMEOUT,
) -> str:
    clean_path = os.path.normpath(str(executable_path).strip().strip('"'))
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>{description}</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
    </BootTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <ExecutionTimeLimit>{timeout}</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{clean_path}</Command>
      <Arguments>{arguments}</Arguments>
    </Exec>
  </Actions>
</Task>"""
