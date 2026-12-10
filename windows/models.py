from __future__ import annotations

import enum
import hashlib
import json
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


class AdapterType(str, enum.Enum):
    WIFI = "wifi"
    ETHERNET = "ethernet"
    VPN = "vpn"
    VIRTUAL = "virtual"
    LOOPBACK = "loopback"
    OTHER = "other"


@dataclass
class DNSFamilyConfig:
    family: str
    is_dhcp: bool
    servers: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> DNSFamilyConfig:
        return cls(
            family=data.get("family", "ipv4"),
            is_dhcp=bool(data.get("is_dhcp", True)),
            servers=list(data.get("servers", [])),
        )


@dataclass
class AdapterInfo:
    name: str
    interface_index: int
    guid: Optional[str] = None
    mac_address: Optional[str] = None
    description: str = ""
    adapter_type: AdapterType = AdapterType.OTHER
    is_connected: bool = False
    is_virtual: bool = False
    ipv4_config: DNSFamilyConfig = field(default_factory=lambda: DNSFamilyConfig("ipv4", True))
    ipv6_config: DNSFamilyConfig = field(default_factory=lambda: DNSFamilyConfig("ipv6", True))

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["adapter_type"] = self.adapter_type.value
        return d

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> AdapterInfo:
        return cls(
            name=data["name"],
            interface_index=int(data["interface_index"]),
            guid=data.get("guid"),
            mac_address=data.get("mac_address"),
            description=data.get("description", ""),
            adapter_type=AdapterType(data.get("adapter_type", "other")),
            is_connected=bool(data.get("is_connected", False)),
            is_virtual=bool(data.get("is_virtual", False)),
            ipv4_config=DNSFamilyConfig.from_dict(data.get("ipv4_config", {"family": "ipv4", "is_dhcp": True})),
            ipv6_config=DNSFamilyConfig.from_dict(data.get("ipv6_config", {"family": "ipv6", "is_dhcp": True})),
        )


@dataclass
class BackupRecord:
    version: int = 1
    backup_id: str = ""
    created_at: str = ""
    adapter_name: str = ""
    interface_index: int = 0
    guid: Optional[str] = None
    ipv4_config: DNSFamilyConfig = field(default_factory=lambda: DNSFamilyConfig("ipv4", True))
    ipv6_config: DNSFamilyConfig = field(default_factory=lambda: DNSFamilyConfig("ipv6", True))
    checksum: str = ""

    def calculate_checksum(self) -> str:
        payload = {
            "version": self.version,
            "adapter_name": self.adapter_name,
            "interface_index": self.interface_index,
            "guid": self.guid,
            "ipv4_config": self.ipv4_config.to_dict(),
            "ipv6_config": self.ipv6_config.to_dict(),
        }
        canonical_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        return hashlib.sha256(canonical_bytes).hexdigest()

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> BackupRecord:
        rec = cls(
            version=int(data.get("version", 1)),
            backup_id=data.get("backup_id", ""),
            created_at=data.get("created_at", ""),
            adapter_name=data["adapter_name"],
            interface_index=int(data.get("interface_index", 0)),
            guid=data.get("guid"),
            ipv4_config=DNSFamilyConfig.from_dict(data["ipv4_config"]),
            ipv6_config=DNSFamilyConfig.from_dict(data["ipv6_config"]),
            checksum=data.get("checksum", ""),
        )
        return rec

    def is_valid(self) -> bool:
        if not self.checksum:
            return False
        return self.checksum == self.calculate_checksum()


@dataclass
class ActivationResult:
    success: bool
    adapter_name: str
    resolver_ip: str
    ipv4_activated: bool = False
    ipv6_coverage: str = "unprotected"
    probe_passed: bool = False
    backup_file: Optional[str] = None
    error_message: Optional[str] = None


@dataclass
class RestorationResult:
    success: bool
    adapter_name: str
    ipv4_restored: bool = False
    ipv6_restored: bool = False
    restored_ipv4_dhcp: bool = False
    restored_ipv6_dhcp: bool = False
    restored_servers: Dict[str, List[str]] = field(default_factory=dict)
    error_message: Optional[str] = None


@dataclass
class LeakageReport:
    has_ipv6_leakage: bool
    ipv6_dns_servers: List[str] = field(default_factory=list)
    details: str = ""
