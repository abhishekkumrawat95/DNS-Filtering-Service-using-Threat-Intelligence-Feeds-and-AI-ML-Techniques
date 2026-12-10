from __future__ import annotations

import json
import logging
import os
import re
import socket
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

from windows.executor import SubprocessExecutor, WindowsCommandExecutor
from windows.models import (
    ActivationResult,
    AdapterInfo,
    AdapterType,
    BackupRecord,
    DNSFamilyConfig,
    LeakageReport,
    RestorationResult,
)

logger = logging.getLogger("windows.dns_manager")


def get_system_config_dir() -> Path:
    program_data = os.environ.get("ProgramData") or os.environ.get("ALLUSERSPROFILE") or r"C:\ProgramData"
    candidate = Path(program_data) / "DNSFilteringService"
    try:
        candidate.mkdir(parents=True, exist_ok=True)
        test_file = candidate / ".perm_check"
        test_file.touch()
        test_file.unlink(missing_ok=True)
        return candidate
    except Exception:
        fallback = Path(os.environ.get("LOCALAPPDATA", os.path.expanduser("~"))) / "DNSFilteringService"
        fallback.mkdir(parents=True, exist_ok=True)
        return fallback


DEFAULT_CONFIG_DIR = get_system_config_dir()


class WindowsDNSManager:

    def __init__(
        self,
        executor: Optional[WindowsCommandExecutor] = None,
        config_dir: Optional[Path] = None,
        probe_resolver: Optional[Callable[[str, int], bool]] = None,
    ) -> None:
        self.executor = executor if executor is not None else SubprocessExecutor()
        self.config_dir = Path(config_dir) if config_dir is not None else DEFAULT_CONFIG_DIR
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.state_file = self.config_dir / "dns_state.json"
        self._probe_resolver_fn = probe_resolver


    def discover_adapters(self) -> List[AdapterInfo]:
        ps_cmd = [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            (
                "Get-NetAdapter | Select-Object Name, InterfaceIndex, InterfaceDescription, "
                "Status, MacAddress, Virtual, InterfaceGuid | ConvertTo-Json -Compress"
            ),
        ]
        ret, stdout, stderr = self.executor.execute(ps_cmd, timeout=10.0)
        if ret != 0 or not stdout.strip():
            logger.warning(f"PowerShell Get-NetAdapter failed (rc={ret}): {stderr}. Falling back to netsh.")
            return self._discover_adapters_netsh()

        try:
            raw_adapters = json.loads(stdout)
            if isinstance(raw_adapters, dict):
                raw_adapters = [raw_adapters]
        except Exception as exc:
            logger.error(f"Failed to parse NetAdapter JSON: {exc}. Falling back to netsh.")
            return self._discover_adapters_netsh()

        dns_map = self._get_dns_client_addresses_powershell()
        adapters: List[AdapterInfo] = []

        for item in raw_adapters:
            name = str(item.get("Name", "")).strip()
            if not name:
                continue

            desc = str(item.get("InterfaceDescription", "")).strip()
            ifindex = int(item.get("InterfaceIndex", 0))
            is_connected = str(item.get("Status", "")).lower() == "up"
            is_virtual = bool(item.get("Virtual", False))
            guid = str(item.get("InterfaceGuid", "")).strip() or None
            mac = str(item.get("MacAddress", "")).strip() or None

            atype = self._classify_adapter(name, desc, is_virtual)
            if atype == AdapterType.VIRTUAL:
                is_virtual = True

            ipv4_dns, ipv6_dns = dns_map.get(ifindex, (DNSFamilyConfig("ipv4", True), DNSFamilyConfig("ipv6", True)))

            adapter = AdapterInfo(
                name=name,
                interface_index=ifindex,
                guid=guid,
                mac_address=mac,
                description=desc,
                adapter_type=atype,
                is_connected=is_connected,
                is_virtual=is_virtual,
                ipv4_config=ipv4_dns,
                ipv6_config=ipv6_dns,
            )
            adapters.append(adapter)

        return adapters

    def _classify_adapter(self, name: str, desc: str, is_virtual_flag: bool) -> AdapterType:
        combined = f"{name} {desc}".lower()

        vpn_keywords = [
            "vpn", "wireguard", "tailscale", "zerotier", "tap-windows",
            "openvpn", "cisco", "fortinet", "palo alto", "globalprotect"
        ]
        if any(k in combined for k in vpn_keywords):
            return AdapterType.VPN

        virtual_keywords = [
            "hyper-v", "virtual", "vethernet", "vmware", "virtualbox",
            "wsl", "loopback", "host-only", "nat", "multipass"
        ]
        if is_virtual_flag or any(k in combined for k in virtual_keywords):
            return AdapterType.VIRTUAL

        wifi_keywords = ["wi-fi", "wifi", "wlan", "wireless", "802.11"]
        if any(k in combined for k in wifi_keywords):
            return AdapterType.WIFI

        eth_keywords = ["ethernet", "gigabit", "realtek pcie", "intel(r) ethernet", "lan"]
        if any(k in combined for k in eth_keywords):
            return AdapterType.ETHERNET

        return AdapterType.OTHER

    def _get_dns_client_addresses_powershell(self) -> Dict[int, Tuple[DNSFamilyConfig, DNSFamilyConfig]]:
        ps_cmd = [
            "powershell.exe",
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            (
                "Get-DnsClientServerAddress | Select-Object InterfaceIndex, AddressFamily, "
                "ServerAddresses | ConvertTo-Json -Compress"
            ),
        ]
        ret, stdout, _ = self.executor.execute(ps_cmd, timeout=10.0)
        result: Dict[int, Tuple[DNSFamilyConfig, DNSFamilyConfig]] = {}
        if ret != 0 or not stdout.strip():
            return result

        try:
            records = json.loads(stdout)
            if isinstance(records, dict):
                records = [records]

            for r in records:
                ifindex = int(r.get("InterfaceIndex", 0))
                family_num = int(r.get("AddressFamily", 2))
                servers = r.get("ServerAddresses") or []
                if isinstance(servers, str):
                    servers = [servers]

                is_dhcp = len(servers) == 0

                cur_v4, cur_v6 = result.get(
                    ifindex,
                    (DNSFamilyConfig("ipv4", True, []), DNSFamilyConfig("ipv6", True, [])),
                )
                if family_num == 2:
                    cur_v4 = DNSFamilyConfig("ipv4", is_dhcp, [str(s).strip() for s in servers if str(s).strip()])
                elif family_num == 23:
                    cur_v6 = DNSFamilyConfig("ipv6", is_dhcp, [str(s).strip() for s in servers if str(s).strip()])

                result[ifindex] = (cur_v4, cur_v6)
        except Exception as exc:
            logger.debug(f"Failed to parse Get-DnsClientServerAddress output: {exc}")

        return result

    def _discover_adapters_netsh(self) -> List[AdapterInfo]:
        ret, stdout, _ = self.executor.execute(["netsh", "interface", "show", "interface"])
        adapters: List[AdapterInfo] = []
        if ret != 0:
            return adapters

        idx = 1
        for line in stdout.splitlines():
            line = line.strip()
            if not line or "Admin State" in line or "---" in line:
                continue
            parts = re.split(r"\s{2,}", line)
            if len(parts) >= 4:
                state, conn_state, _, name = parts[0], parts[1], parts[2], parts[3]
                is_conn = conn_state.lower() == "connected"
                atype = self._classify_adapter(name, "", False)
                v4_conf = self._get_dns_netsh(name, "ip")
                v6_conf = self._get_dns_netsh(name, "ipv6")
                adapters.append(
                    AdapterInfo(
                        name=name,
                        interface_index=idx,
                        description="",
                        adapter_type=atype,
                        is_connected=is_conn,
                        is_virtual=(atype == AdapterType.VIRTUAL),
                        ipv4_config=v4_conf,
                        ipv6_config=v6_conf,
                    )
                )
                idx += 1
        return adapters

    def _get_dns_netsh(self, adapter_name: str, family: str = "ip") -> DNSFamilyConfig:
        ret, stdout, _ = self.executor.execute(["netsh", "interface", family, "show", "dns", f"name={adapter_name}"])
        fam_name = "ipv4" if family == "ip" else "ipv6"
        if ret != 0 or not stdout:
            return DNSFamilyConfig(family=fam_name, is_dhcp=True, servers=[])

        has_static = "Statically Configured DNS Servers" in stdout
        has_dhcp = "configured through DHCP" in stdout or "DHCP" in stdout

        static_servers: List[str] = []
        all_ip_servers: List[str] = []

        in_static_section = False
        for line in stdout.splitlines():
            line_str = line.strip()
            if "Statically Configured DNS Servers" in line:
                in_static_section = True
            elif ":" in line and not line_str.startswith("Statically Configured"):
                in_static_section = False

            m = re.search(r"(\b(?:\d{1,3}\.){3}\d{1,3}\b|[0-9a-fA-F:]+::[0-9a-fA-F:]*|[0-9a-fA-F:]{4,})", line)
            if m:
                val = m.group(1).strip()
                if val not in ("127.0.0.1", "::1", "0.0.0.0", "None"):
                    if in_static_section and val not in static_servers:
                        static_servers.append(val)
                    if val not in all_ip_servers:
                        all_ip_servers.append(val)

        if has_static and static_servers:
            return DNSFamilyConfig(family=fam_name, is_dhcp=False, servers=static_servers)
        elif has_dhcp and not has_static:
            return DNSFamilyConfig(family=fam_name, is_dhcp=True, servers=[])
        elif static_servers:
            return DNSFamilyConfig(family=fam_name, is_dhcp=False, servers=static_servers)
        else:
            is_dhcp = len(all_ip_servers) == 0 or has_dhcp
            return DNSFamilyConfig(family=fam_name, is_dhcp=is_dhcp, servers=[] if is_dhcp else all_ip_servers)


    def check_port_53_availability(self, host: str = "127.0.0.1") -> Tuple[bool, Optional[str]]:
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            udp_sock.bind((host, 53))
            udp_avail = True
        except OSError as exc:
            udp_avail = False
            udp_err = str(exc)
        finally:
            udp_sock.close()

        tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            tcp_sock.bind((host, 53))
            tcp_avail = True
        except OSError as exc:
            tcp_avail = False
            tcp_err = str(exc)
        finally:
            tcp_sock.close()

        if udp_avail and tcp_avail:
            return True, None

        conflicts: List[str] = []
        if not udp_avail:
            conflicts.append(f"UDP:53 ({udp_err})")
        if not tcp_avail:
            conflicts.append(f"TCP:53 ({tcp_err})")

        return False, f"Port 53 is already occupied: {', '.join(conflicts)}"


    def _get_backup_path(self, adapter_name: str) -> Path:
        safe_name = re.sub(r'[^\w\-_\.]', '_', adapter_name)
        return self.config_dir / f"dns_backup_{safe_name}.json"

    def create_backup(self, adapter: AdapterInfo) -> Path:
        target_path = self._get_backup_path(adapter.name)

        fresh_v4 = self._get_dns_netsh(adapter.name, "ip")
        fresh_v6 = self._get_dns_netsh(adapter.name, "ipv6")
        v4_config = fresh_v4 if fresh_v4.servers else adapter.ipv4_config
        v6_config = fresh_v6 if fresh_v6.servers else adapter.ipv6_config

        rec = BackupRecord(
            version=1,
            backup_id=str(uuid.uuid4()),
            created_at=datetime.now(timezone.utc).isoformat(),
            adapter_name=adapter.name,
            interface_index=adapter.interface_index,
            guid=adapter.guid,
            ipv4_config=v4_config,
            ipv6_config=v6_config,
        )
        rec.checksum = rec.calculate_checksum()

        temp_file = target_path.with_suffix(".tmp")
        try:
            with open(temp_file, "w", encoding="utf-8") as f:
                json.dump(rec.to_dict(), f, indent=2)
                f.flush()
                os.fsync(f.fileno())

            with open(temp_file, "r", encoding="utf-8") as f:
                loaded_dict = json.load(f)
            loaded_rec = BackupRecord.from_dict(loaded_dict)
            if not loaded_rec.is_valid():
                raise ValueError("Generated backup failed SHA-256 integrity check")

            temp_file.replace(target_path)
            logger.info(f"Successfully created verified atomic DNS backup for '{adapter.name}' at {target_path}")
            return target_path

        except Exception as exc:
            if temp_file.exists():
                temp_file.unlink()
            raise RuntimeError(f"Atomic backup creation failed for '{adapter.name}': {exc}") from exc

    def _load_backup_from_dir(self, directory: Path, adapter_name: str) -> Optional[BackupRecord]:
        safe_name = re.sub(r'[^\w\-_\.]', '_', adapter_name)
        backup_path = directory / f"dns_backup_{safe_name}.json"
        if not backup_path.exists():
            return None
        try:
            with open(backup_path, "r", encoding="utf-8") as f:
                data = json.load(f)
            rec = BackupRecord.from_dict(data)
            if rec.is_valid():
                return rec
        except Exception:
            pass
        return None

    def load_backup(self, adapter_name: str) -> Optional[BackupRecord]:
        safe_name = re.sub(r'[^\w\-_\.]', '_', adapter_name)
        primary_path = self.config_dir / f"dns_backup_{safe_name}.json"
        if primary_path.exists():
            try:
                with open(primary_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                rec = BackupRecord.from_dict(data)
                if not rec.is_valid():
                    logger.error(f"Backup file {primary_path} failed SHA-256 checksum verification!")
                    raise ValueError(f"Corrupted backup file for '{adapter_name}': checksum mismatch")
                return rec
            except Exception as exc:
                logger.error(f"Failed to load backup {primary_path}: {exc}")
                raise

        candidate_dirs: List[Path] = []
        prog_data = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "DNSFilteringService"
        if prog_data != self.config_dir:
            candidate_dirs.append(prog_data)
        local_app = Path(os.environ.get("LOCALAPPDATA", os.path.expanduser("~"))) / "DNSFilteringService"
        if local_app != self.config_dir:
            candidate_dirs.append(local_app)

        users_dir = Path(os.environ.get("SystemDrive", "C:")) / "Users"
        if users_dir.is_dir():
            try:
                for u_dir in users_dir.iterdir():
                    if u_dir.is_dir():
                        u_cand = u_dir / "AppData" / "Local" / "DNSFilteringService"
                        if u_cand.is_dir() and u_cand not in candidate_dirs and u_cand != self.config_dir:
                            candidate_dirs.append(u_cand)
            except Exception:
                pass

        for c_dir in candidate_dirs:
            rec = self._load_backup_from_dir(c_dir, adapter_name)
            if rec:
                return rec

        return None


    def detect_ipv6_leakage(self, adapter: AdapterInfo) -> LeakageReport:
        v6_servers = [s for s in adapter.ipv6_config.servers if s not in ("::1", "None")]
        if not v6_servers and adapter.ipv6_config.is_dhcp:
            return LeakageReport(
                has_ipv6_leakage=True,
                ipv6_dns_servers=[],
                details=(
                    "IPv6 uses DHCP / SLAAC autoconfiguration without static loopback. "
                    "IPv6 queries may bypass local IPv4 filtering unless IPv6 local resolver is bound or configured."
                ),
            )

        if v6_servers:
            return LeakageReport(
                has_ipv6_leakage=True,
                ipv6_dns_servers=v6_servers,
                details=f"Active external IPv6 DNS servers detected: {', '.join(v6_servers)}. Unfiltered IPv6 resolution possible.",
            )

        return LeakageReport(
            has_ipv6_leakage=False,
            ipv6_dns_servers=[],
            details="No external IPv6 DNS leakage detected.",
        )

    def probe_resolver_healthy(self, host: str = "127.0.0.1", port: int = 53, timeout: float = 2.0) -> bool:
        if self._probe_resolver_fn is not None:
            return self._probe_resolver_fn(host, port)

        try:
            import dns.message
            import dns.query
            import dns.rdatatype

            q = dns.message.make_query("healthcheck.local", dns.rdatatype.A)
            resp = dns.query.udp(q, host, port=port, timeout=timeout)
            if resp is not None:
                return True
        except Exception:
            pass

        try:
            import dns.message
            import dns.query
            import dns.rdatatype

            q = dns.message.make_query("example.com", dns.rdatatype.A)
            resp = dns.query.udp(q, host, port=port, timeout=timeout)
            return resp is not None
        except Exception as exc:
            logger.debug(f"Resolver health probe to {host}:{port} failed: {exc}")
            return False

    def _find_recovery_binary(self) -> Optional[str]:
        import sys
        app_dir = Path(sys.executable).parent
        candidates = [
            app_dir / "dns_filter_recovery.exe",
            app_dir / "dns_filter_startup_recovery.exe",
            Path.cwd() / "dist_py312" / "DNSFilteringService" / "dns_filter_recovery.exe",
            Path.cwd() / "dist_py312" / "DNSFilteringService" / "dns_filter_startup_recovery.exe",
            Path.cwd() / "dist" / "DNSFilteringService" / "dns_filter_recovery.exe",
            Path.cwd() / "dist" / "DNSFilteringService" / "dns_filter_startup_recovery.exe",
            Path.cwd() / "windows" / "startup_recovery.py",
            Path.cwd() / "startup_recovery.py",
        ]
        for candidate in candidates:
            if candidate.is_file():
                return str(candidate)
        return None

    def _ensure_recovery_task(self, recovery_bin: str) -> Tuple[bool, str]:
        try:
            from windows.task_scheduler import check_recovery_task_exists, register_boot_recovery_task
            if check_recovery_task_exists(executor=self.executor):
                return (True, "Already registered")

            if recovery_bin.endswith(".py"):
                import sys
                return register_boot_recovery_task(
                    executable_path=sys.executable,
                    arguments=f'"{recovery_bin}" --no-probe',
                    executor=self.executor,
                )
            else:
                return register_boot_recovery_task(
                    executable_path=recovery_bin,
                    arguments="--no-probe",
                    executor=self.executor,
                )
        except Exception as exc:
            return (False, str(exc))

    def activate_protection(
        self,
        adapter_name: str,
        resolver_ip: str = "127.0.0.1",
        confirm: bool = False,
        service_pid: Optional[int] = None,
        watchdog_pid: Optional[int] = None,
    ) -> ActivationResult:
        if not confirm:
            return ActivationResult(
                success=False,
                adapter_name=adapter_name,
                resolver_ip=resolver_ip,
                error_message="Explicit user confirmation required before modifying Windows DNS configuration.",
            )

        if not self.executor.is_admin():
            return ActivationResult(
                success=False,
                adapter_name=adapter_name,
                resolver_ip=resolver_ip,
                error_message="Administrator privileges required to modify Windows DNS settings.",
            )

        if not self.probe_resolver_healthy(resolver_ip, 53):
            return ActivationResult(
                success=False,
                adapter_name=adapter_name,
                resolver_ip=resolver_ip,
                probe_passed=False,
                error_message=f"Local DNS resolver is not responding on {resolver_ip}:53. Activation aborted.",
            )

        adapters = self.discover_adapters()
        target = next((a for a in adapters if a.name.lower() == adapter_name.lower()), None)
        if not target:
            return ActivationResult(
                success=False,
                adapter_name=adapter_name,
                resolver_ip=resolver_ip,
                error_message=f"Network adapter '{adapter_name}' not found.",
            )

        recovery_bin = self._find_recovery_binary()
        if recovery_bin:
            task_ok, task_err = self._ensure_recovery_task(recovery_bin)
            if not task_ok:
                return ActivationResult(
                    success=False,
                    adapter_name=adapter_name,
                    resolver_ip=resolver_ip,
                    error_message=f"Failed to register boot recovery safeguard task: {task_err}",
                )

        try:
            backup_path = self.create_backup(target)
        except Exception as exc:
            return ActivationResult(
                success=False,
                adapter_name=adapter_name,
                resolver_ip=resolver_ip,
                error_message=f"Failed to create verified configuration backup: {exc}",
            )

        leak_report = self.detect_ipv6_leakage(target)
        ipv6_coverage = "leakage_detected" if leak_report.has_ipv6_leakage else "covered"

        cmd_set_v4 = [
            "netsh", "interface", "ip", "set", "dns",
            f"name={target.name}", "static", resolver_ip, "register=none"
        ]
        ret_v4, stdout_v4, stderr_v4 = self.executor.execute(cmd_set_v4)
        if ret_v4 != 0:
            logger.error(f"Failed to set IPv4 DNS: {stderr_v4 or stdout_v4}")
            self._rollback_adapter(target, self.load_backup(target.name))
            return ActivationResult(
                success=False,
                adapter_name=target.name,
                resolver_ip=resolver_ip,
                backup_file=str(backup_path),
                error_message=f"Failed to set IPv4 DNS ({stderr_v4 or stdout_v4}). Automatically rolled back.",
            )

        time.sleep(0.5)
        if not self.probe_resolver_healthy(resolver_ip, 53):
            logger.critical("Post-activation resolver probe failed! Executing automatic emergency rollback.")
            self._rollback_adapter(target, self.load_backup(target.name))
            return ActivationResult(
                success=False,
                adapter_name=target.name,
                resolver_ip=resolver_ip,
                probe_passed=False,
                backup_file=str(backup_path),
                error_message="Post-activation resolution probe failed. Configuration automatically restored.",
            )

        self._save_state(target.name, resolver_ip, str(backup_path), service_pid=service_pid, watchdog_pid=watchdog_pid)

        return ActivationResult(
            success=True,
            adapter_name=target.name,
            resolver_ip=resolver_ip,
            ipv4_activated=True,
            ipv6_coverage=ipv6_coverage,
            probe_passed=True,
            backup_file=str(backup_path),
        )


    def _rollback_adapter(self, adapter: AdapterInfo, backup: Optional[BackupRecord]) -> bool:
        if not backup:
            return False
        res = self._apply_restoration(backup)
        return res.success

    def restore_protection(self, adapter_name: Optional[str] = None) -> RestorationResult:
        if not self.executor.is_admin():
            logger.warning("Current process lacks admin privileges to restore DNS. Attempting elevated helper...")
            rec_bin = self._find_recovery_binary()
            if rec_bin:
                try:
                    import subprocess
                    import sys
                    if rec_bin.endswith(".py"):
                        ps_arg = f"-FilePath '{sys.executable}' -ArgumentList '\"{rec_bin}\" --force --no-probe' -Verb RunAs -Wait"
                    else:
                        ps_arg = f"-FilePath '{rec_bin}' -ArgumentList '--force --no-probe' -Verb RunAs -Wait"
                    ret = subprocess.run(
                        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", f"Start-Process {ps_arg}"],
                        capture_output=True,
                        timeout=30,
                    )
                    if ret.returncode == 0:
                        self._clear_state()
                        return RestorationResult(
                            success=True,
                            adapter_name=adapter_name or "restored",
                            restored_servers={},
                        )
                except Exception as elev_exc:
                    logger.error(f"Failed to run elevated recovery helper: {elev_exc}")

            return RestorationResult(
                success=False,
                adapter_name=adapter_name or "unknown",
                error_message="Administrator privileges required to restore Windows DNS settings.",
            )

        if not adapter_name:
            state = self._read_state()
            if state and "adapter_name" in state:
                adapter_name = state["adapter_name"]

        if not adapter_name:
            return RestorationResult(
                success=False,
                adapter_name="unknown",
                error_message="No active adapter name specified or recorded in state file.",
            )

        try:
            backup = self.load_backup(adapter_name)
        except Exception as exc:
            return RestorationResult(
                success=False,
                adapter_name=adapter_name,
                error_message=f"Failed to load valid backup: {exc}",
            )

        if not backup:
            return RestorationResult(
                success=False,
                adapter_name=adapter_name,
                error_message=f"No backup record found for '{adapter_name}'.",
            )

        res = self._apply_restoration(backup)
        if res.success:
            self._clear_state()
            logger.info(f"Successfully restored original DNS configuration for '{adapter_name}'.")

        return res

    def _apply_restoration(self, backup: BackupRecord) -> RestorationResult:
        target_name = backup.adapter_name
        v4 = backup.ipv4_config
        v6 = backup.ipv6_config

        ipv4_ok = False
        ipv6_ok = False
        restored_servers: Dict[str, List[str]] = {"ipv4": [], "ipv6": []}

        if v4.servers and not v4.is_dhcp:
            first_ip = v4.servers[0]
            cmd_first = ["netsh", "interface", "ip", "set", "dns", f"name={target_name}", "static", first_ip, "register=none"]
            ret, stdout, stderr = self.executor.execute(cmd_first)
            if ret == 0:
                ipv4_ok = True
                restored_servers["ipv4"].append(first_ip)
                for idx, sec_ip in enumerate(v4.servers[1:], start=2):
                    cmd_add = ["netsh", "interface", "ip", "add", "dns", f"name={target_name}", sec_ip, f"index={idx}"]
                    r_add, _, _ = self.executor.execute(cmd_add)
                    if r_add == 0:
                        restored_servers["ipv4"].append(sec_ip)
            else:
                logger.error(f"Failed to restore primary static IPv4 DNS ({first_ip}) for '{target_name}': {stderr or stdout}")
        else:
            cmd_v4 = ["netsh", "interface", "ip", "set", "dns", f"name={target_name}", "source=dhcp"]
            ret, stdout, stderr = self.executor.execute(cmd_v4)
            ipv4_ok = (ret == 0)
            if not ipv4_ok:
                logger.error(f"Failed to restore IPv4 DHCP for '{target_name}': {stderr or stdout}")

        if v6.servers and not v6.is_dhcp:
            first_v6 = v6.servers[0]
            cmd_first_v6 = ["netsh", "interface", "ipv6", "set", "dns", f"name={target_name}", "static", first_v6]
            ret6, stdout6, stderr6 = self.executor.execute(cmd_first_v6)
            if ret6 == 0:
                ipv6_ok = True
                restored_servers["ipv6"].append(first_v6)
                for idx, sec_v6 in enumerate(v6.servers[1:], start=2):
                    cmd_add_v6 = ["netsh", "interface", "ipv6", "add", "dns", f"name={target_name}", sec_v6, f"index={idx}"]
                    r_add6, _, _ = self.executor.execute(cmd_add_v6)
                    if r_add6 == 0:
                        restored_servers["ipv6"].append(sec_v6)
            else:
                logger.error(f"Failed to restore primary static IPv6 DNS ({first_v6}) for '{target_name}': {stderr6 or stdout6}")
        else:
            cmd_v6 = ["netsh", "interface", "ipv6", "set", "dns", f"name={target_name}", "source=dhcp"]
            ret6, _, _ = self.executor.execute(cmd_v6)
            ipv6_ok = (ret6 == 0)

        overall_success = ipv4_ok

        return RestorationResult(
            success=overall_success,
            adapter_name=target_name,
            ipv4_restored=ipv4_ok,
            ipv6_restored=ipv6_ok,
            restored_ipv4_dhcp=v4.is_dhcp,
            restored_ipv6_dhcp=v6.is_dhcp,
            restored_servers=restored_servers,
            error_message=None if overall_success else "IPv4 DNS restoration command returned non-zero code",
        )


    def _save_state(
        self,
        adapter_name: str,
        resolver_ip: str,
        backup_file: str,
        service_pid: Optional[int] = None,
        watchdog_pid: Optional[int] = None,
    ) -> None:
        state = {
            "active": True,
            "adapter_name": adapter_name,
            "resolver_ip": resolver_ip,
            "backup_file": backup_file,
            "activated_at": datetime.now(timezone.utc).isoformat(),
            "service_pid": service_pid,
            "watchdog_pid": watchdog_pid,
        }
        with open(self.state_file, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=2)

    def _read_state(self) -> Optional[Dict[str, Any]]:
        candidate_dirs = [self.config_dir]
        prog_data = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "DNSFilteringService"
        if prog_data not in candidate_dirs:
            candidate_dirs.append(prog_data)
        local_app = Path(os.environ.get("LOCALAPPDATA", os.path.expanduser("~"))) / "DNSFilteringService"
        if local_app not in candidate_dirs:
            candidate_dirs.append(local_app)

        users_dir = Path(os.environ.get("SystemDrive", "C:")) / "Users"
        if users_dir.is_dir():
            try:
                for u_dir in users_dir.iterdir():
                    if u_dir.is_dir():
                        u_cand = u_dir / "AppData" / "Local" / "DNSFilteringService"
                        if u_cand.is_dir() and u_cand not in candidate_dirs:
                            candidate_dirs.append(u_cand)
            except Exception:
                pass

        for c_dir in candidate_dirs:
            s_file = c_dir / "dns_state.json"
            if s_file.exists():
                try:
                    with open(s_file, "r", encoding="utf-8") as f:
                        data = json.load(f)
                    if data:
                        return data
                except Exception:
                    pass
        return None

    def _clear_state(self) -> None:
        candidate_dirs = [self.config_dir]
        prog_data = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "DNSFilteringService"
        if prog_data not in candidate_dirs:
            candidate_dirs.append(prog_data)
        local_app = Path(os.environ.get("LOCALAPPDATA", os.path.expanduser("~"))) / "DNSFilteringService"
        if local_app not in candidate_dirs:
            candidate_dirs.append(local_app)

        users_dir = Path(os.environ.get("SystemDrive", "C:")) / "Users"
        if users_dir.is_dir():
            try:
                for u_dir in users_dir.iterdir():
                    if u_dir.is_dir():
                        u_cand = u_dir / "AppData" / "Local" / "DNSFilteringService"
                        if u_cand.is_dir() and u_cand not in candidate_dirs:
                            candidate_dirs.append(u_cand)
            except Exception:
                pass

        for c_dir in candidate_dirs:
            s_file = c_dir / "dns_state.json"
            if s_file.exists():
                try:
                    s_file.unlink()
                except Exception as exc:
                    logger.warning(f"Failed to remove state file in {c_dir}: {exc}")

    def detect_dirty_shutdown(self) -> Optional[BackupRecord]:
        state = self._read_state()
        if state and state.get("active"):
            adapter_name = state.get("adapter_name")
            if adapter_name:
                try:
                    rec = self.load_backup(adapter_name)
                    if rec:
                        return rec
                except Exception:
                    pass

        try:
            adapters = self.discover_adapters()
            for adp in adapters:
                v4_servers = adp.ipv4_config.servers
                if v4_servers and v4_servers[0] in ("127.0.0.1", "0.0.0.0"):
                    rec = self.load_backup(adp.name)
                    if rec:
                        return rec
        except Exception:
            pass

        return None
