#!/usr/bin/python3
# coding=utf-8

"""
CLI wrapper around huaweirouter.HuaweiRouter.

Improvements vs original:
- argparse subcommands (no brittle sys.argv indexing)
- credentials via flags or environment variables
- consistent exit codes (0 OK, 1 WARN/failed)

Added in previous versions:
- topology_table subcommand: prints a host->router/AP table derived from get_topology()
- output format option for topology_table: text (default), json, html

Added (hosts):
- hosts_table subcommand: prints host info derived from /api/system/HostInfo
  Columns: Hostname, IP, RSSI, Router/AP(parent MAC if topology available), Interface Type, Device Brand
  Output format: text (default), json, html

Added (mac filters):
- list_mac_filters subcommand: prints MAC filter lists (black/white) for 2.4G and 5G
  Output format: text (default), json
- clear_mac_filters subcommand: clears blacklist/whitelist/both

Refactor:
- set_mac_filter is now a command group with sub-actions:
    set_mac_filter add    (default upsert; optional --replace)
    set_mac_filter remove
    set_mac_filter clear  (alias of clear_mac_filters)

WLAN radio:
- get_radio prints current /api/ntwk/wlanradio JSON
- set_radio verifies requested values by reading back GET /api/ntwk/wlanradio
- set_enable2g and set_enable5g are wrappers around set_radio_mode() to avoid duplication

Debug:
- --debug prints HTTP request/response dumps from huaweirouter.HuaweiRouter
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime
from html import escape
from typing import Any, Dict, Iterable, List

from huaweirouter import HuaweiRouter, HuaweiRouterError


def nagios_status(status: str, message: str, host: str) -> str:
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return f"{status}: [{host}] [{timestamp}] {message}"


def env_default(name: str, default: str = "") -> str:
    v = os.getenv(name)
    return v if v is not None and v != "" else default


def _parse_bool_arg(v: str) -> bool:
    s = v.strip().lower()
    if s in ("true", "1", "yes", "on"):
        return True
    if s in ("false", "0", "no", "off"):
        return False
    raise ValueError("value must be one of: true/false/1/0/yes/no/on/off")


NAME_KEYS = ("HostName", "DeviceName", "Name", "hostname", "devicename", "name")


def pick_name(node: Dict[str, Any]) -> str:
    for k in NAME_KEYS:
        v = node.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()
    if isinstance(node.get("HostID"), str) and node["HostID"].strip():
        return node["HostID"].strip()
    if isinstance(node.get("MACAddress"), str) and node["MACAddress"].strip():
        return node["MACAddress"].strip()
    return "<unknown>"


def is_router_self(node: Dict[str, Any]) -> bool:
    return str(node.get("routerSelf", "0")) == "1"


def iter_children(node: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    kids = node.get("ConnectedDevices")
    if isinstance(kids, list):
        for k in kids:
            if isinstance(k, dict):
                yield k


def topology_rows(roots: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []

    main_router_mac = "-"
    for r in roots:
        if is_router_self(r) and isinstance(r.get("MACAddress"), str):
            main_router_mac = r["MACAddress"].strip() or "-"
            break

    def walk(node: Dict[str, Any], parent_router_mac: str) -> None:
        mac = str(node.get("MACAddress", "") or "").strip()
        access = str(node.get("AccessType", "") or "").strip()
        hilink = str(node.get("HiLinkType", "") or "").strip()
        has_children = any(True for _ in iter_children(node))

        acts_as_router = has_children and hilink.lower() == "device"

        if mac and not is_router_self(node):
            rows.append(
                {
                    "host": pick_name(node),
                    "mac": mac,
                    "access": access or "-",
                    "parent_router_mac": parent_router_mac or "-",
                }
            )

        next_parent = mac if acts_as_router else parent_router_mac
        for child in iter_children(node):
            walk(child, next_parent)

    for r in roots:
        if is_router_self(r):
            continue
        walk(r, main_router_mac)

    rows.sort(key=lambda x: (x["parent_router_mac"], x["access"], x["host"], x["mac"]))
    return rows


def render_text_table(rows: List[Dict[str, str]]) -> str:
    headers = ["Host", "MAC", "Access", "Router/AP (parent MAC)"]
    if not rows:
        return "No devices.\n"

    w0 = max(len(headers[0]), *(len(r["host"]) for r in rows))
    w1 = max(len(headers[1]), *(len(r["mac"]) for r in rows))
    w2 = max(len(headers[2]), *(len(r["access"]) for r in rows))
    w3 = max(len(headers[3]), *(len(r["parent_router_mac"]) for r in rows))

    def line() -> str:
        return f"+-{'-' * w0}-+-{'-' * w1}-+-{'-' * w2}-+-{'-' * w3}-+"

    out = []
    out.append(line())
    out.append(
        f"| {headers[0].ljust(w0)} | {headers[1].ljust(w1)} | {headers[2].ljust(w2)} | {headers[3].ljust(w3)} |"
    )
    out.append(line())
    for r in rows:
        out.append(
            f"| {r['host'].ljust(w0)} | {r['mac'].ljust(w1)} | {r['access'].ljust(w2)} | {r['parent_router_mac'].ljust(w3)} |"
        )
    out.append(line())
    out.append("")
    return "\n".join(out)


def render_html_table(rows: List[Dict[str, str]], title: str) -> str:
    tr = []
    for r in rows:
        tr.append(
            "<tr>"
            f"<td>{escape(r['host'])}</td>"
            f"<td><code>{escape(r['mac'])}</code></td>"
            f"<td>{escape(r['access'])}</td>"
            f"<td><code>{escape(r['parent_router_mac'])}</code></td>"
            "</tr>"
        )
    trs = "\n".join(tr)

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{escape(title)}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif; margin: 16px; }}
  h1 {{ font-size: 18px; margin: 0 0 12px; }}
  table {{ border-collapse: collapse; width: 100%; max-width: 1100px; }}
  th, td {{ border: 1px solid rgba(127,127,127,.35); padding: 8px 10px; text-align: left; }}
  th {{ background: rgba(127,127,127,.12); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace; }}
</style>
</head>
<body>
  <h1>{escape(title)}</h1>
  <table>
    <thead>
      <tr>
        <th>Host</th>
        <th>MAC</th>
        <th>Access</th>
        <th>Router/AP (parent MAC)</th>
      </tr>
    </thead>
    <tbody>
      {trs if trs else "<tr><td colspan='4'>No devices.</td></tr>"}
    </tbody>
  </table>
</body>
</html>
"""


def _s(x: Any, default: str = "-") -> str:
    if x is None:
        return default
    if isinstance(x, str):
        v = x.strip()
        return v if v else default
    return str(x)


def _mac_norm(x: Any) -> str:
    s = _s(x, "")
    return s.lower().replace("-", ":")


def hostinfo_rows(
    hosts: List[Dict[str, Any]],
    mac_to_parent: Dict[str, str],
) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    for h in hosts:
        mac = _mac_norm(h.get("MACAddress"))
        host = _s(h.get("HostName") or h.get("ActualName") or h.get("ID"))
        ip = _s(h.get("IPAddress"))
        rssi = _s(h.get("rssi"))
        parent = _s(mac_to_parent.get(mac), "-")
        dev_brands = _s(h.get("DevBrands"), "-")
        interface_type = _s(h.get("InterfaceType"), "-")

        rows.append(
            {
                "host": host,
                "dev_brands": dev_brands,
                "ip": ip,
                "mac": mac,
                "parent_router_mac": parent,
                "interface_type": interface_type,
            }
        )

    rows.sort(key=lambda r: (r["parent_router_mac"], r["ip"], r["host"]))
    return rows


def render_hosts_text_table(rows: List[Dict[str, str]]) -> str:
    headers = ["Host Name", "Device Brand", "IP", "MAC", "Parent MAC", "Interface Type"]
    if not rows:
        return "No devices.\n"

    max_widths = [25, 15, 15, 17, 17, 15]

    w0 = min(max(len(headers[0]), max(len(r["host"]) for r in rows)), max_widths[0])
    w1 = min(max(len(headers[1]), max(len(r["dev_brands"]) for r in rows)), max_widths[1])
    w2 = min(max(len(headers[2]), max(len(r["ip"]) for r in rows)), max_widths[2])
    w3 = min(max(len(headers[3]), max(len(r["mac"]) for r in rows)), max_widths[3])
    w4 = min(max(len(headers[4]), max(len(r["parent_router_mac"]) for r in rows)), max_widths[4])
    w5 = min(max(len(headers[5]), max(len(r["interface_type"]) for r in rows)), max_widths[5])

    w0 = max(w0, len(headers[0]))
    w1 = max(w1, len(headers[1]))
    w2 = max(w2, len(headers[2]))
    w3 = max(w3, len(headers[3]))
    w4 = max(w4, len(headers[4]))
    w5 = max(w5, len(headers[5]))

    def truncate_cell(text: str, width: int) -> str:
        if len(text) <= width:
            return text.ljust(width)
        return (text[:width - 3] + "...").ljust(width)

    def line() -> str:
        return f"+-{'-' * w0}-+-{'-' * w1}-+-{'-' * w2}-+-{'-' * w3}-+-{'-' * w4}-+-{'-' * w5}-+"

    out = []
    out.append(line())
    out.append(
        f"| {truncate_cell(headers[0], w0)} | {truncate_cell(headers[1], w1)} | {truncate_cell(headers[2], w2)} | {truncate_cell(headers[3], w3)} | {truncate_cell(headers[4], w4)} | {truncate_cell(headers[5], w5)} |"
    )
    out.append(line())
    for r in rows:
        out.append(
            f"| {truncate_cell(r['host'], w0)} | {truncate_cell(r['dev_brands'], w1)} | {truncate_cell(r['ip'], w2)} | {truncate_cell(r['mac'], w3)} | {truncate_cell(r['parent_router_mac'], w4)} | {truncate_cell(r['interface_type'], w5)} |"
        )
    out.append(line())
    out.append("")
    return "\n".join(out)


def render_hosts_html_table(rows: List[Dict[str, str]], title: str) -> str:
    tr = []
    for r in rows:
        tr.append(
            "<tr>"
            f"<td>{escape(r['host'])}</td>"
            f"<td>{escape(r['dev_brands'])}</td>"
            f"<td>{escape(r['ip'])}</td>"
            f"<td>{escape(r['mac'])}</td>"
            f"<td>{escape(r['parent_router_mac'])}</td>"
            f"<td>{escape(r['interface_type'])}</td>"
            "</tr>"
        )
    trs = "\n".join(tr)

    tbody_content = trs if trs else "<tr><td colspan='6'>No devices.</td></tr>"

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>{escape(title)}</title>
<style>
  :root {{ color-scheme: light dark; }}
  body {{ font-family: system-ui, -apple-system, Segoe UI, Roboto, Arial, sans-serif; margin: 16px; }}
  h1 {{ font-size: 18px; margin: 0 0 12px; }}
  table {{ border-collapse: collapse; width: 100%; max-width: 1100px; }}
  th, td {{ border: 1px solid rgba(127,127,127,.35); padding: 8px 10px; text-align: left; }}
  th {{ background: rgba(127,127,127,.12); }}
  code {{ font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace; }}
  @media (max-width: 768px) {{
    table {{ font-size: 14px; }}
    th, td {{ padding: 6px 8px; }}
  }}
</style>
</head>
<body>
  <h1>{escape(title)}</h1>
  <table>
    <thead>
      <tr>
        <th>Host Name</th>
        <th>Device Brand</th>
        <th>IP</th>
        <th>MAC</th>
        <th>Parent MAC</th>
        <th>Interface Type</th>
      </tr>
    </thead>
    <tbody>
      {tbody_content}
    </tbody>
  </table>
</body>
</html>
"""


def render_mac_filters_text(bands: List[Dict[str, Any]]) -> str:
    if not bands:
        return "No MAC filter data.\n"

    def fmt_entries(entries: List[Dict[str, Any]]) -> List[str]:
        out: List[str] = []
        for e in entries or []:
            if not isinstance(e, dict):
                continue
            mac = _s(e.get("MACAddress"), "")
            host = _s(e.get("HostName"), "")
            if not mac:
                continue
            out.append(f"- {mac}" + (f"  ({host})" if host and host != "-" else ""))
        return out or ["- (none)"]

    lines: List[str] = []
    for b in bands:
        band = _s(b.get("band"), "-")
        enabled = bool(b.get("enabled", False))
        policy = b.get("policy")
        lines.append(f"== {band} ==")
        lines.append(f"Enabled: {enabled}  Policy: {_s(policy)}")
        lines.append("Blacklist:")
        lines.extend(fmt_entries(b.get("blacklist", [])))
        lines.append("Whitelist:")
        lines.extend(fmt_entries(b.get("whitelist", [])))
        lines.append("")

    return "\n".join(lines)


def cmd_get_dbho(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        obj = router.get_dbho()
        print(json.dumps(obj, ensure_ascii=False, indent=2))
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to get DBHO: {e}", args.router), file=sys.stderr)
        return 2


def cmd_set_dbho(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        enable = _parse_bool_arg(args.enable)
        router.set_dbho(enable)
        print(nagios_status("OK", f"DbhoEnable set to {enable}", args.router))
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to set DBHO: {e}", args.router), file=sys.stderr)
        return 2


def cmd_wait_wifi_sync(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        ok = router.wait_wifi_sync(timeout=args.timeout, interval=args.interval)
        if ok:
            print(nagios_status("OK", "WiFi sync completed (WifisyncStatus=true)", args.router))
            return 0
        print(nagios_status("WARN", "WiFi sync timed out (still not synced)", args.router), file=sys.stderr)
        return 1
    except Exception as e:
        print(nagios_status("ERROR", f"failed while waiting for WiFi sync: {e}", args.router), file=sys.stderr)
        return 2


def cmd_get_topology(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        topo = router.get_topology()
        print(json.dumps(topo, ensure_ascii=False))
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to get topology: {e}", args.router), file=sys.stderr)
        return 2


def cmd_topology_table(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        topo = router.get_topology()
        if not isinstance(topo, list) or not all(isinstance(x, dict) for x in topo):
            print(nagios_status("WARN", "topology response is not a list of objects", args.router), file=sys.stderr)
            return 1

        rows = topology_rows(topo)

        fmt = args.format
        if fmt == "json":
            payload = {"router": args.router, "count": len(rows), "rows": rows}
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0

        if fmt == "html":
            title = f"Huawei Topology — {args.router}"
            print(render_html_table(rows, title))
            return 0

        print(render_text_table(rows), end="")
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to get topology table: {e}", args.router), file=sys.stderr)
        return 2


def cmd_hosts_table(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        hosts = router.get_hosts_info()

        mac_to_parent: Dict[str, str] = {}
        if not args.no_topology:
            try:
                topo = router.get_topology()
                if isinstance(topo, list) and all(isinstance(x, dict) for x in topo):
                    trows = topology_rows(topo)
                    for tr in trows:
                        mac_to_parent[_mac_norm(tr.get("mac"))] = _s(tr.get("parent_router_mac"), "-")
                else:
                    print(nagios_status("WARN", "topology response is not a list of objects; parent router will be '-'", args.router), file=sys.stderr)
            except Exception as e:
                print(nagios_status("WARN", f"topology query failed; parent router will be '-': {e}", args.router), file=sys.stderr)

        rows = hostinfo_rows(hosts, mac_to_parent)

        if args.format == "json":
            payload = {"router": args.router, "count": len(rows), "rows": rows}
            print(json.dumps(payload, ensure_ascii=False, indent=2))
            return 0

        if args.format == "html":
            title = f"Huawei Hosts Table — {args.router}"
            html_output = render_hosts_html_table(rows, title)

            if sys.platform.startswith("win"):
                os.environ["PYTHONIOENCODING"] = "utf-8"
                if hasattr(sys.stdout, "reconfigure"):
                    sys.stdout.reconfigure(encoding="utf-8")

            encoded_output = html_output.encode("utf-8", errors="replace").decode("utf-8")
            print(encoded_output)
            return 0

        print(render_hosts_text_table(rows), end="")
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to get hosts table: {e}", args.router), file=sys.stderr)
        return 2


def cmd_check_eth_ports(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        exit_code = 0
        high_speed_ports = []
        low_speed_ports = []
        inactive_ports = []

        eth = router.get_eth_negotiation()
        if eth is not None:
            ethlist = eth.get("ethintflist", [])
            for port in ethlist:
                status = port.get("Status")
                speed = port.get("Speed")
                name = port.get("PortName", "?")

                if status == 1:
                    if isinstance(speed, (int, float)) and speed < 1000:
                        low_speed_ports.append(name)
                        exit_code = 1
                    else:
                        high_speed_ports.append(name)
                else:
                    inactive_ports.append(name)

        if not inactive_ports:
            inactive_ports = ["none"]
        if not low_speed_ports:
            low_speed_ports = ["none"]
        if not high_speed_ports:
            high_speed_ports = ["none"]

        status = "OK" if exit_code == 0 else "WARN"
        message = (
            f"High speed:{' '.join(high_speed_ports)} "
            f"Low speed:{' '.join(low_speed_ports)} Inactive:{' '.join(inactive_ports)}"
        )
        print(nagios_status(status, message, args.router))
        return exit_code
    except Exception as e:
        print(nagios_status("ERROR", f"failed to check ethernet ports: {e}", args.router), file=sys.stderr)
        return 2


def cmd_check_repeater_signal(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        threshold = args.threshold
        state = router.get_repeater_state()
        if not state or state.get("signal", "") == "":
            print(nagios_status("OK", "not a repeater", args.router))
            return 0

        signal = state.get("signal")
        if isinstance(signal, (int, float)) and signal < threshold:
            message = f"Repeater signal weak {signal}. Threshold={threshold}"
            print(nagios_status("WARN", message, args.router))
            return 1

        message = f"Repeater signal normal {signal}. Threshold={threshold}"
        print(nagios_status("OK", message, args.router))
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to check repeater signal: {e}", args.router), file=sys.stderr)
        return 2


def cmd_check_repeater_radio(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        desired = args.state
        state = router.get_repeater_state()
        if not state or state.get("signal", "") == "":
            print(nagios_status("OK", "not a repeater", args.router))
            return 0

        actual = state.get("radio")
        if actual != desired:
            message = f"Repeater radio state not equals to {desired} (Actual={actual})"
            print(nagios_status("WARN", message, args.router))
            return 1

        message = f"Repeater radio state = {desired}"
        print(nagios_status("OK", message, args.router))
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to check repeater radio: {e}", args.router), file=sys.stderr)
        return 2


def cmd_check_repeater_ssid(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        desired = args.ssid
        state = router.get_repeater_state()
        if not state:
            print(nagios_status("WARN", "failed to read repeater state", args.router))
            return 1

        if state.get("Wlan24SSID") != desired:
            message = f"Wlan24SSID not equals to {desired} - {state.get('Wlan24SSID')}"
            print(nagios_status("WARN", message, args.router))
            return 1
        if state.get("Wlan5SSID") != desired:
            message = f"Wlan5SSID not equals to {desired} - {state.get('Wlan5SSID')}"
            print(nagios_status("WARN", message, args.router))
            return 1

        message = f"SSID matches {desired}"
        print(nagios_status("OK", message, args.router))
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to check repeater SSID: {e}", args.router), file=sys.stderr)
        return 2


def cmd_set_mac_filter(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        if args.action == "add":
            router.set_mac_filter(
                blacklist=(args.policy == "black"),
                hostname=args.host,
                mac_address=args.mac,
                preserve_existing=(not args.replace),
                remove=False,
            )
            action = "blacklisted" if args.policy == "black" else "whitelisted"
            message = f"{action} {args.host} {args.mac}@{args.router}"
            print(nagios_status("OK", message, args.router))
            return 0

        if args.action == "remove":
            router.set_mac_filter(
                blacklist=(args.policy == "black"),
                hostname="",
                mac_address=args.mac,
                preserve_existing=True,
                remove=True,
            )
            action = "removed from blacklist" if args.policy == "black" else "removed from whitelist"
            message = f"{action} {args.mac}@{args.router}"
            print(nagios_status("OK", message, args.router))
            return 0

        if args.action == "clear":
            router.clear_mac_filters(which=args.which)
            print(nagios_status("OK", f"cleared mac filters ({args.which})", args.router))
            return 0

        print(nagios_status("ERROR", "unknown set_mac_filter action", args.router), file=sys.stderr)
        return 2

    except Exception as e:
        print(nagios_status("ERROR", f"mac filter operation failed: {e}", args.router), file=sys.stderr)
        return 2


def cmd_list_mac_filters(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        bands = router.list_mac_filters()
    except Exception as e:
        print(nagios_status("ERROR", f"failed to list mac filters: {e}", args.router), file=sys.stderr)
        return 2

    if args.format == "json":
        payload = {"router": args.router, "bands": bands}
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print(render_mac_filters_text(bands), end="")
    return 0


def cmd_clear_mac_filters(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        router.clear_mac_filters(which=args.which)
        print(nagios_status("OK", f"cleared mac filters ({args.which})", args.router))
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to clear mac filters: {e}", args.router), file=sys.stderr)
        return 2


def cmd_get_radio(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        radio = router.get_wlan_radio()
        print(json.dumps(radio, ensure_ascii=False, indent=2))
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to get radio: {e}", args.router), file=sys.stderr)
        return 2


def cmd_set_radio(router: HuaweiRouter, args: argparse.Namespace) -> int:
    def parse_bool_flag(v):
        if v is None:
            return None
        return _parse_bool_arg(v)

    def parse_int_or_none(v):
        if v is None:
            return None
        return int(v)

    try:
        router.set_radio_mode(
            enable_2g=parse_bool_flag(args.enable_2g),
            enable_5g=parse_bool_flag(args.enable_5g),
            init_enable_2g=parse_bool_flag(args.init_enable_2g),
            init_enable_5g=parse_bool_flag(args.init_enable_5g),
            power_mode=parse_int_or_none(args.power_mode),
            wlan_mode=parse_int_or_none(args.wlan_mode),
        )
        print(nagios_status("OK", "radio settings applied and verified", args.router))
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to set radio: {e}", args.router), file=sys.stderr)
        return 2


def cmd_set_enable2g(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        enable = _parse_bool_arg(args.enable)
        router.set_enable2g(enable)
        print(nagios_status("OK", f"Enable2G set to {enable} and verified", args.router))
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to set Enable2G: {e}", args.router), file=sys.stderr)
        return 2


def cmd_set_enable5g(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        enable = _parse_bool_arg(args.enable)
        router.set_enable5g(enable)
        print(nagios_status("OK", f"Enable5G set to {enable} and verified", args.router))
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to set Enable5G: {e}", args.router), file=sys.stderr)
        return 2


def cmd_get_ssid(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        state = router.get_repeater_state()

        ssid_2g = state.get("Wlan24SSID")
        ssid_5g = state.get("Wlan5SSID")

        out = {"ssid_2g": ssid_2g, "ssid_5g": ssid_5g}
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0

    except Exception as e:
        print(nagios_status("ERROR", f"failed to get SSID: {e}", args.router), file=sys.stderr)
        return 2


def cmd_set_ssid(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        router.set_ssid(
            ssid=args.ssid,
            channel_2g=args.channel_2g,
            channel_5g=args.channel_5g,
            username=args.user,
        )
        print(nagios_status("OK", f"SSID set to {args.ssid}", args.router))
        return 0
    except Exception as e:
        print(nagios_status("ERROR", f"failed to set SSID: {e}", args.router), file=sys.stderr)
        return 2


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=os.path.basename(sys.argv[0]))
    p.add_argument("router", help="Router hostname or IP (e.g. 192.168.3.1)")
    p.add_argument("--user", default=env_default("HUAWEI_USER", "admin"), help="Router username (env: HUAWEI_USER)")
    p.add_argument("--password", default=env_default("HUAWEI_PASS", ""), help="Router password (env: HUAWEI_PASS)")
    p.add_argument("--timeout", type=float, default=float(env_default("HUAWEI_TIMEOUT", "10")), help="HTTP timeout seconds")

    p.add_argument("--debug", action="store_true", help="Print HTTP request/response dumps")
    p.add_argument("--debug-max-body", type=int, default=4000, help="Max chars of body to print in debug dumps")

    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("get_topology", help="Print topology JSON")

    s = sub.add_parser("topology_table", help="Print host->router/AP topology as table")
    s.add_argument("-f", "--format", choices=["text", "json", "html"], default="text", help="Output format")

    s = sub.add_parser("hosts_table", help="Print hosts from /api/system/HostInfo as table")
    s.add_argument("-f", "--format", choices=["text", "json", "html"], default="text", help="Output format")
    s.add_argument("--no-topology", action="store_true", help="Do not query topology to infer parent router/AP")

    s = sub.add_parser("list_mac_filters", help="List MAC filters (blacklist/whitelist) for 2.4G and 5G")
    s.add_argument("-f", "--format", choices=["text", "json"], default="text", help="Output format")

    s = sub.add_parser("clear_mac_filters", help="Clear MAC filter blacklist/whitelist")
    s.add_argument("which", choices=["black", "white", "both"], help="Which list to clear")

    sub.add_parser("check_eth_ports", help="Check ethernet ports speed/status")

    s = sub.add_parser("check_repeater_signal", help="Check repeater RSSI/signal")
    s.add_argument("--threshold", type=int, default=-80)

    s = sub.add_parser("check_repeater_radio", help="Check repeater radio state equals desired")
    s.add_argument("state", help="Desired radio state value (as returned by API)")

    s = sub.add_parser("check_repeater_ssid", help="Check repeater SSID matches desired")
    s.add_argument("ssid", help="Desired SSID")

    s = sub.add_parser("set_mac_filter", help="MAC filter operations")
    mac_sub = s.add_subparsers(dest="action", required=True)

    a = mac_sub.add_parser("add", help="Add/update MAC filter entry (upsert by default)")
    a.add_argument("policy", choices=["white", "black"], help="white=allowlist, black=denylist")
    a.add_argument("host", help="Host name label")
    a.add_argument("mac", help="MAC address (aa:bb:cc:dd:ee:ff)")
    a.add_argument("--replace", action="store_true", help="Replace list instead of preserving existing")

    r = mac_sub.add_parser("remove", help="Remove a MAC from a list")
    r.add_argument("policy", choices=["white", "black"], help="white=allowlist, black=denylist")
    r.add_argument("mac", help="MAC address (aa:bb:cc:dd:ee:ff)")

    c = mac_sub.add_parser("clear", help="Clear blacklist/whitelist/both (alias of clear_mac_filters)")
    c.add_argument("which", choices=["black", "white", "both"], help="Which list to clear")

    sub.add_parser("get_radio", help="Get current WLAN radio settings as JSON")

    s = sub.add_parser("set_radio", help="Enable/disable radios")
    s.add_argument("--enable-2g", dest="enable_2g", default=None, help="true/false")
    s.add_argument("--enable-5g", dest="enable_5g", default=None, help="true/false")
    s.add_argument("--init-enable-2g", dest="init_enable_2g", default=None, help="true/false")
    s.add_argument("--init-enable-5g", dest="init_enable_5g", default=None, help="true/false")
    s.add_argument("--power-mode", dest="power_mode", default=None, help="Power mode (integer)")
    s.add_argument("--wlan-mode", dest="wlan_mode", default=None, help="WLAN mode (integer)")

    s = sub.add_parser("set_enable2g", help="Enable/disable 2.4GHz radio and verify by readback")
    s.add_argument("enable", help="true/false")

    s = sub.add_parser("set_enable5g", help="Enable/disable 5GHz radio and verify by readback")
    s.add_argument("enable", help="true/false")

    sub.add_parser("get_ssid", help="Get SSID settings as JSON")

    s = sub.add_parser("set_ssid", help="Set SSID for both 2.4G and 5G (preserves existing WiFi password)")
    s.add_argument("ssid", help="New SSID")
    s.add_argument("--channel-2g", type=int, default=None, help="2.4GHz channel (default: keep current)")
    s.add_argument("--channel-5g", type=int, default=None, help="5GHz channel (default: keep current)")

    sub.add_parser("get_dbho", help="Get dual-band (DBHO) status")

    s = sub.add_parser("set_dbho", help="Enable/disable dual-band (DBHO)")
    s.add_argument("enable", help="true/false")

    s = sub.add_parser("wait_wifi_sync", help="Wait until WiFi is synced to all mesh routers")
    s.add_argument("--timeout", type=float, default=120.0, help="Max seconds to wait")
    s.add_argument("--interval", type=float, default=2.0, help="Polling interval seconds")

    return p


def main() -> int:
    args = build_parser().parse_args()

    if not args.password:
        print(nagios_status("ERROR", "password is empty. Provide --password or set HUAWEI_PASS.", args.router), file=sys.stderr)
        return 2

    router = HuaweiRouter(
        args.router,
        timeout=args.timeout,
        verify_tls=False,
        debug=args.debug,
        debug_max_body=args.debug_max_body,
    )

    try:
        router.login(args.user, args.password)
    except HuaweiRouterError as e:
        print(nagios_status("ERROR", f"login failed: {e}", args.router), file=sys.stderr)
        return 2
    except Exception as e:
        print(nagios_status("ERROR", f"unexpected error during login: {e}", args.router), file=sys.stderr)
        return 2

    try:
        if args.cmd == "get_topology":
            return cmd_get_topology(router, args)
        if args.cmd == "topology_table":
            return cmd_topology_table(router, args)
        if args.cmd == "hosts_table":
            return cmd_hosts_table(router, args)
        if args.cmd == "list_mac_filters":
            return cmd_list_mac_filters(router, args)
        if args.cmd == "clear_mac_filters":
            return cmd_clear_mac_filters(router, args)
        if args.cmd == "check_eth_ports":
            return cmd_check_eth_ports(router, args)
        if args.cmd == "check_repeater_signal":
            return cmd_check_repeater_signal(router, args)
        if args.cmd == "check_repeater_radio":
            return cmd_check_repeater_radio(router, args)
        if args.cmd == "check_repeater_ssid":
            return cmd_check_repeater_ssid(router, args)
        if args.cmd == "set_mac_filter":
            return cmd_set_mac_filter(router, args)
        if args.cmd == "get_radio":
            return cmd_get_radio(router, args)
        if args.cmd == "set_radio":
            return cmd_set_radio(router, args)
        if args.cmd == "set_enable2g":
            return cmd_set_enable2g(router, args)
        if args.cmd == "set_enable5g":
            return cmd_set_enable5g(router, args)
        if args.cmd == "get_ssid":
            return cmd_get_ssid(router, args)
        if args.cmd == "set_ssid":
            return cmd_set_ssid(router, args)
        if args.cmd == "get_dbho":
            return cmd_get_dbho(router, args)
        if args.cmd == "set_dbho":
            return cmd_set_dbho(router, args)
        if args.cmd == "wait_wifi_sync":
            return cmd_wait_wifi_sync(router, args)

    except HuaweiRouterError as e:
        print(nagios_status("ERROR", f"API error: {e}", args.router), file=sys.stderr)
        return 2

    print(nagios_status("ERROR", "unknown command", args.router), file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())