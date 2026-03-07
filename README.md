# Huawei Router Control (huaweictl)

A Python-based CLI tool and library for managing Huawei mesh WiFi routers via their web API.

## Overview

This project provides:

- **[`huaweirouter.py`](huaweirouter.py)**: A Python library (`HuaweiRouter` class) for interacting with Huawei router APIs
- **[`huaweictl.py`](huaweictl.py)**: A command-line interface wrapper for Nagios monitoring and router administration

## Features

### Core Capabilities

- **Authentication**: SCRAM-SHA-256 based login with CSRF token handling
- **SSL/TLS Support**: Auto-detects HTTPS, supports self-signed certificates
- **Topology Discovery**: Maps connected devices and mesh network structure
- **Host Information**: Retrieves detailed client device information
- **MAC Filtering**: Manage blacklist/whitelist for 2.4GHz and 5GHz bands
- **Radio Control**: Enable/disable WiFi bands, configure power settings
- **SSID Management**: Set network names and channels
- **Dual-Band Steering**: Configure DBHO (Dual-Band Handover) settings
- **Nagios Integration**: Formatted output for monitoring systems

### CLI Commands

| Command | Description |
|---------|-------------|
| `get_topology` | Print raw topology JSON |
| `topology_table` | Display host→router/AP topology as formatted table |
| `hosts_table` | Show connected hosts from `/api/system/HostInfo` |
| `list_mac_filters` | List MAC filters (blacklist/whitelist) per band |
| `clear_mac_filters` | Clear MAC filter lists |
| `set_mac_filter add` | Add/update a MAC filter entry |
| `set_mac_filter remove` | Remove a MAC from filter list |
| `set_mac_filter clear` | Clear filter lists (alias) |
| `check_eth_ports` | Check Ethernet port speed/status (Nagios) |
| `check_repeater_signal` | Check repeater RSSI signal strength |
| `check_repeater_radio` | Check repeater radio state |
| `check_repeater_ssid` | Verify repeater SSID configuration |
| `get_radio` | Get current radio settings (Enable2G, Enable5G, PowerMode, etc.) |
| `set_radio` | Enable/disable 2.4G/5G radios (reads existing values first) |
| `set_enable2g` | Toggle 2.4GHz radio |
| `set_enable5g` | Toggle 5GHz radio |
| `get_ssid` | Get current SSID settings |
| `set_ssid` | Set SSID for both bands |
| `get_dbho` | Get dual-band steering status |
| `set_dbho` | Enable/disable dual-band steering |
| `wait_wifi_sync` | Wait for WiFi sync across mesh routers |

## Installation

### Requirements

- Python 3.6+
- Dependencies:
  - `requests`
  - `pycryptodome` (Crypto)
  - `lxml`

```bash
pip install requests pycryptodome lxml
```

## Usage

### Command-Line Interface

```bash
# Basic syntax
python huaweictl.py <router_ip> --password <password> <command> [options]
```

#### Environment Variables

Set credentials via environment:

```bash
export HUAWEI_USER=admin
export HUAWEI_PASS=your_password
export HUAWEI_TIMEOUT=15
```

#### Examples

```bash
# View network topology as table
python huaweictl.py 192.168.3.1 --password secret topology_table

# List all connected hosts with JSON output
python huaweictl.py 192.168.3.1 --password secret hosts_table -f json

# Add MAC to blacklist
python huaweictl.py 192.168.3.1 --password secret set_mac_filter add black MyDevice AA:BB:CC:DD:EE:FF

# Check Ethernet port status (Nagios)
python huaweictl.py 192.168.3.1 --password secret check_eth_ports

# Enable 5GHz radio
python huaweictl.py 192.168.3.1 --password secret set_enable5g true

# Get radio settings
python huaweictl.py 192.168.3.1 --password secret get_radio

# Set SSID for both bands (preserves existing WiFi password)
python huaweictl.py 192.168.3.1 --password secret set_ssid "MyNetwork"
python huaweictl.py 192.168.3.1 --password secret set_ssid "MyNetwork" --channel-2g 11 --channel-5g 36

# Wait for WiFi sync (timeout 120s)
python huaweictl.py 192.168.3.1 --password secret wait_wifi_sync --timeout 120
```

### Python Library

```python
from huaweirouter import HuaweiRouter

# Initialize router connection
router = HuaweiRouter(
    hostname="192.168.3.1",
    scheme=None,          # Auto-detect http/https
    auto_https=True,      # Try HTTPS first
    verify_tls=False,     # Accept self-signed certs
    timeout=10.0,
    debug=False,
)

# Login
router.login("admin", "password")

# Get topology
topology = router.get_topology()

# Get connected hosts
hosts = router.get_hosts_info()

# Manage MAC filters
router.set_mac_filter(
    blacklist=True,
    hostname="BlockedDevice",
    mac_address="AA:BB:CC:DD:EE:FF",
    preserve_existing=True,
)

# Control radios
router.set_radio_mode(enable_2g=True, enable_5g=False)

# Set SSID
router.set_ssid(ssid="MyNetwork", channel_2g=6, channel_5g=36)
```

## API Reference

### HuaweiRouter Class

#### Initialization

```python
HuaweiRouter(
    hostname: str,
    scheme: Optional[str] = None,      # "http", "https", or None (auto)
    auto_https: bool = True,           # Try HTTPS first
    verify_tls: bool = True,           # Set False for self-signed certs
    session: Optional[requests.Session] = None,
    timeout: float = 10.0,
    user_agent: str = "huaweictl/2.1",
    debug: bool = False,
    debug_max_body: int = 4000,
)
```

#### Authentication

- [`fetch_csrf()`](huaweirouter.py:436): Fetch CSRF tokens from router HTML
- [`login(username, password)`](huaweirouter.py:461): Authenticate with SCRAM-SHA-256

#### Network Discovery

- [`get_topology()`](huaweirouter.py:523): Get mesh network topology
- [`get_hosts_info()`](huaweirouter.py:526): Get connected host information
- [`get_eth_negotiation()`](huaweirouter.py:519): Get Ethernet port negotiation status
- [`get_repeater_state()`](huaweirouter.py:515): Get repeater/WDS state

#### WiFi Configuration

- [`get_wlan_radio()`](huaweirouter.py:532): Get radio configuration (Enable2G, Enable5G, PowerMode, WLANMode, etc.)
- [`set_radio_mode(...)`](huaweirouter.py:538): Configure radio settings (reads current values first, only updates specified fields)
- [`set_enable2g(enable)`](huaweirouter.py:597): Toggle 2.4GHz radio
- [`set_enable5g(enable)`](huaweirouter.py:605): Toggle 5GHz radio
- [`get_ssid()`](huaweirouter.py:804): Get SSID settings
- [`set_ssid(...)`](huaweirouter.py:816): Set SSID configuration (reads current settings first, preserves encrypted WiFi password)

#### MAC Filtering

- [`get_wlan_filter_enhance()`](huaweirouter.py:617): Get raw MAC filter data
- [`list_mac_filters()`](huaweirouter.py:716): Get formatted MAC filter lists
- [`clear_mac_filters(which)`](huaweirouter.py:741): Clear filter lists
- [`set_mac_filter(...)`](huaweirouter.py:760): Add/remove MAC filter entries

#### Dual-Band Steering

- [`get_dbho()`](huaweirouter.py:869): Get DBHO (Dual-Band Handover) status
- [`set_dbho(enable)`](huaweirouter.py:881): Enable/disable DBHO

#### Ethernet

- [`get_port_mode()`](huaweirouter.py:505): Get Ethernet port mode
- [`set_port_mode(mode)`](huaweirouter.py:511): Set Ethernet port mode

## Output Formats

### Text Tables

ASCII-formatted tables for terminal display:

```
+----------------+-----------------+--------+----------------------+
| Host           | MAC             | Access | Router/AP (parent)   |
+----------------+-----------------+--------+----------------------+
| Device1        | aa:bb:cc:dd:ee  | wlan   | 11:22:33:44:55:66    |
+----------------+-----------------+--------+----------------------+
```

### JSON

Structured output for scripting:

```json
{
  "router": "192.168.3.1",
  "count": 5,
  "rows": [...]
}
```

### HTML

Self-contained HTML tables for web display or email reports.

## Nagios Integration

Commands return standardized exit codes:

- **0 (OK)**: Operation successful
- **1 (WARN)**: Warning condition (e.g., low signal, slow port)
- **2 (ERROR)**: Operation failed

Output format:
```
STATUS: [hostname] [timestamp] message
```

Example Nagios command definition:
```
define command {
    command_name    check_huawei_ports
    command_line    $USER1$/huaweictl.py $HOSTADDRESS$ --password $ARG1$ check_eth_ports
}
```

## Notes

### MAC Address Format

- Input: Any format (aa:bb:cc:dd:ee:ff, AA-BB-CC-DD-EE-FF, etc.)
- Output: Normalized to uppercase colon-separated (AA:BB:CC:DD:EE:FF)
- Some firmware versions reject lowercase MAC addresses

### SSL/TLS

The library handles both HTTP and HTTPS connections:

1. Auto-detects HTTPS by trying `https://` first
2. Falls back to `http://` if HTTPS fails
3. Supports self-signed certificates with `verify_tls=False`

### API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/system/user_login_nonce` | POST | Login step 1 |
| `/api/system/user_login_proof` | POST | Login step 2 |
| `/api/device/topology` | GET | Network topology |
| `/api/system/HostInfo` | GET | Connected hosts |
| `/api/ntwk/wlanradio` | GET/POST | Radio settings |
| `/api/ntwk/wlanfilterenhance` | GET/POST | MAC filters |
| `/api/ntwk/WlanGuideBasic` | GET/POST | SSID settings |
| `/api/ntwk/wlandbho` | GET/POST | Dual-band steering |
| `/api/ntwk/repeaterstate` | GET | Repeater status |
| `/api/ntwk/ethnegotiation` | GET | Ethernet negotiation |

## License

This project is provided as-is for educational and personal use.

## Contributing

Contributions welcome! Please ensure:

- Python 3.6+ compatibility
- Type hints where appropriate
- Docstrings for public methods
- Backward compatibility for CLI commands
