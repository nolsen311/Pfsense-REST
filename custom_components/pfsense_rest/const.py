"""The pfSense component."""

from __future__ import annotations

from typing import Final

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import PERCENTAGE, UnitOfTemperature, UnitOfTime

DEFAULT_USERNAME = "admin"
DOMAIN = "pfsense_rest"

# REST API v2 auth. pfRest v2 accepts three mutually-exclusive schemes; the
# config entry records which one it uses in ``CONF_AUTH_METHOD``.
#   api_key -> ``x-api-key`` header (key generated at System > REST API > Keys)
#   basic   -> HTTP Basic with a pfSense local username + password
#   jwt     -> Bearer token minted from POST /api/v2/auth/jwt with those creds
CONF_API_KEY = "api_key"
CONF_AUTH_METHOD = "auth_method"

AUTH_METHOD_API_KEY = "api_key"
AUTH_METHOD_BASIC = "basic"
AUTH_METHOD_JWT = "jwt"
# Netgate official API: username/password login to the Nexus controller.
AUTH_METHOD_NETGATE = "netgate"
AUTH_METHODS = (
    AUTH_METHOD_API_KEY,
    AUTH_METHOD_BASIC,
    AUTH_METHOD_JWT,
    AUTH_METHOD_NETGATE,
)

UNDO_UPDATE_LISTENER = "undo_update_listener"

PLATFORMS = [
    "sensor",
    "switch",
    "button",
    "device_tracker",
    "binary_sensor",
    "update",
]
LOADED_PLATFORMS = "loaded_platforms"

PFSENSE_CLIENT = "pfsense_client"
COORDINATOR = "coordinator"
HEALTH = "health"
SAFE_UPGRADE = "safe_upgrade"
DEVICE_TRACKER_COORDINATOR = "device_tracker_coordinator"
SHOULD_RELOAD = "should_reload"
TRACKED_MACS = "tracked_macs"
DEFAULT_SCAN_INTERVAL = 30
CONF_TLS_INSECURE = "tls_insecure"
DEFAULT_TLS_INSECURE = False
DEFAULT_VERIFY_SSL = True

CONF_DEVICE_TRACKER_ENABLED = "device_tracker_enabled"
DEFAULT_DEVICE_TRACKER_ENABLED = False

CONF_DEVICE_TRACKER_SCAN_INTERVAL = "device_tracker_scan_interval"
DEFAULT_DEVICE_TRACKER_SCAN_INTERVAL = 150

CONF_DEVICE_TRACKER_CONSIDER_HOME = "device_tracker_consider_home"
DEFAULT_DEVICE_TRACKER_CONSIDER_HOME = 0

CONF_DEVICES = "devices"

CONF_RULE_SWITCH_KILL_STATES = "rule_switch_kill_states"
DEFAULT_RULE_SWITCH_KILL_STATES = False
# Opt-in gate for the firmware Install button (Netgate backend). The upgrade
# path is built from the API spec and not yet verified on hardware; remove
# this option once a real upgrade has been confirmed.
CONF_FIRMWARE_INSTALL_UNVERIFIED = "firmware_install_unverified"
DEFAULT_FIRMWARE_INSTALL_UNVERIFIED = False
# Safe firmware upgrade (Netgate's advice): snapshot, encrypted config backup,
# remove add-on packages, upgrade, reinstall them.
CONF_FIRMWARE_SAFE_UPGRADE = "firmware_safe_upgrade"
DEFAULT_FIRMWARE_SAFE_UPGRADE = False
CONF_FIRMWARE_BACKUP_PASSWORD = "firmware_backup_password"
CONF_FIRMWARE_KEEP_PACKAGES = "firmware_keep_packages"
DEFAULT_FIRMWARE_KEEP_PACKAGES = "Nexus, Netgate_Firmware_Upgrade"
# Never removed: Nexus is the API Home Assistant is talking to.
ALWAYS_KEEP_PACKAGES = frozenset({"Nexus"})

COUNT = "count"

BYTES_RECEIVED = "bytes_received"
BYTES_SENT = "bytes_sent"
PACKETS_RECEIVED = "packets_received"
PACKETS_SENT = "packets_sent"
DATA_PACKETS = "packets"
DATA_RATE_PACKETS_PER_SECOND = f"{DATA_PACKETS}/{UnitOfTime.SECONDS}"

ICON_MEMORY = "mdi:memory"

SENSOR_TYPES: Final[dict[str, SensorEntityDescription]] = {
    "telemetry.wan_ip": SensorEntityDescription(
        key="telemetry.wan_ip",
        name="WAN IP Address",
        icon="mdi:public",
    ),
    "telemetry.mbuf.used_percent": SensorEntityDescription(
        key="telemetry.mbuf.used_percent",
        name="Memory Buffers Used Percentage",
        native_unit_of_measurement=PERCENTAGE,
        icon=ICON_MEMORY,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "telemetry.memory.swap_used_percent": SensorEntityDescription(
        key="telemetry.memory.swap_used_percent",
        name="Memory Swap Used Percentage",
        native_unit_of_measurement=PERCENTAGE,
        icon=ICON_MEMORY,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "telemetry.memory.used_percent": SensorEntityDescription(
        key="telemetry.memory.used_percent",
        name="Memory Used Percentage",
        native_unit_of_measurement=PERCENTAGE,
        icon=ICON_MEMORY,
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "ntp.offset_ms": SensorEntityDescription(
        key="ntp.offset_ms",
        name="NTP Offset",
        native_unit_of_measurement=UnitOfTime.MILLISECONDS,
        icon="mdi:clock-check-outline",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "ntp.stratum": SensorEntityDescription(
        key="ntp.stratum",
        name="NTP Stratum",
        icon="mdi:clock-check-outline",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "state_table.current": SensorEntityDescription(
        key="state_table.current",
        name="State Table Entries",
        native_unit_of_measurement=COUNT,
        icon="mdi:table-network",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "state_table.used_percent": SensorEntityDescription(
        key="state_table.used_percent",
        name="State Table Usage",
        native_unit_of_measurement=PERCENTAGE,
        icon="mdi:table-network",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "state_table.limit": SensorEntityDescription(
        key="state_table.limit",
        name="State Table Limit",
        native_unit_of_measurement=COUNT,
        icon="mdi:table-network",
    ),
    "telemetry.cpu.used_percent": SensorEntityDescription(
        key="telemetry.cpu.used_percent",
        name="CPU Usage",
        native_unit_of_measurement=PERCENTAGE,
        icon="mdi:speedometer-medium",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "telemetry.cpu.count": SensorEntityDescription(
        key="telemetry.cpu.count",
        name="CPU Count",
        native_unit_of_measurement=COUNT,
        icon="mdi:speedometer-medium",
    ),
    "telemetry.system.load_average.one_minute": SensorEntityDescription(
        key="telemetry.system.load_average.one_minute",
        name="System Load Average One Minute",
        icon="mdi:speedometer-slow",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "telemetry.system.load_average.five_minute": SensorEntityDescription(
        key="telemetry.system.load_average.five_minute",
        name="System Load Average Five Minute",
        icon="mdi:speedometer-slow",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "telemetry.system.load_average.fifteen_minute": SensorEntityDescription(
        key="telemetry.system.load_average.fifteen_minute",
        name="System Load Average Fifteen Minute",
        icon="mdi:speedometer-slow",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "telemetry.system.temp": SensorEntityDescription(
        key="telemetry.system.temp",
        name="System Temperature",
        native_unit_of_measurement=UnitOfTemperature.CELSIUS,
        device_class=SensorDeviceClass.TEMPERATURE,
        icon="mdi:thermometer",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "dhcp_stats.leases.total": SensorEntityDescription(
        key="dhcp_stats.leases.total",
        name="DHCP Leases Total",
        native_unit_of_measurement="clients",
        icon="mdi:ip-network-outline",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "dhcp_stats.leases.online": SensorEntityDescription(
        key="dhcp_stats.leases.online",
        name="DHCP Leases Online",
        native_unit_of_measurement="clients",
        icon="mdi:ip-network-outline",
        state_class=SensorStateClass.MEASUREMENT,
    ),
    "dhcp_stats.leases.idle_offline": SensorEntityDescription(
        key="dhcp_stats.leases.idle_offline",
        name="DHCP Leases Idle/Offline",
        native_unit_of_measurement="clients",
        icon="mdi:ip-network-outline",
        state_class=SensorStateClass.MEASUREMENT,
    ),
}

SERVICE_START_SERVICE = "start_service"
SERVICE_STOP_SERVICE = "stop_service"
SERVICE_RESTART_SERVICE = "restart_service"
SERVICE_RESET_STATE_TABLE = "reset_state_table"
SERVICE_KILL_STATES = "kill_states"
SERVICE_SYSTEM_HALT = "system_halt"
SERVICE_SYSTEM_REBOOT = "system_reboot"
SERVICE_SEND_WOL = "send_wol"
SERVICE_SET_DEFAULT_GATEWAY = "set_default_gateway"
SERVICE_EXEC_COMMAND = "exec_command"
