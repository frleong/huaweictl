#!/usr/bin/python3
# coding=utf-8

"""
CLI wrapper around huaweirouter.HuaweiRouter.

Improvements vs original:
- argparse subcommands (no brittle sys.argv indexing)
- credentials via flags or environment variables
- consistent exit codes (0 OK, 1 WARN/failed)

Added in this version:
- topology_table subcommand: prints a host->router/AP table derived from get_topology()
- output format option for topology_table: text (default), json, html

Added (hosts):
- hosts_table subcommand: prints host info derived from /api/system/HostInfo
  Columns: Hostname, IP, RSSI, Router/AP(parent MAC if topology available)
  Output format: text (default), json
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from html import escape
from typing import Any, Dict, Iterable, List

from huaweirouter import HuaweiRouter, HuaweiRouterError


def env_default(name: str, default: str = "") -> str:
    v = os.getenv(name)
    return v if v is not None and v != "" else default


# ----------------------------
# Topology table logic
# ----------------------------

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
    # Some firmwares include {"routerSelf": 1} marker entry
    return str(node.get("routerSelf", "0")) == "1"


def iter_children(node: Dict[str, Any]) -> Iterable[Dict[str, Any]]:
    kids = node.get("ConnectedDevices")
    if isinstance(kids, list):
        for k in kids:
            if isinstance(k, dict):
                yield k


def topology_rows(roots: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """
    Flatten get_topology() into rows:
      host, mac, access, parent_router_mac

    The "parent router" is inferred as:
      - top-level devices attach to the main router (routerSelf MAC if present, else "-")
      - if a node has children and HiLinkType == "Device", that node is treated as an AP/extender/router
        for its subtree, and becomes the parent_router_mac for those children.
    """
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


# ----------------------------
# HostInfo (hosts_table) logic
# ----------------------------

def _s(x: Any, default: str = "-") -> str:
    if x is None:
        return default
    if isinstance(x, str):
        v = x.strip()
        return v if v else default
    return str(x)


def _mac_norm(x: Any) -> str:
    # Minimal normalization for joining HostInfo with topology MACs
    # - lower-case
    # - replace '-' with ':'
    s = _s(x, "")
    return s.lower().replace("-", ":")


def hostinfo_rows(
    hosts: List[Dict[str, Any]],
    mac_to_parent: Dict[str, str],
) -> List[Dict[str, str]]:
    rows: List[Dict[str, str]] = []
    for h in hosts:
        mac = _mac_norm(h.get("MACAddress"))
        # HostName 在 HostInfo 里比较常用；部分固件可能使用 ActualName
        host = _s(h.get("HostName") or h.get("ActualName") or h.get("ID"))
        ip = _s(h.get("IPAddress"))
        rssi = _s(h.get("rssi"))
        parent = _s(mac_to_parent.get(mac), "-")

        rows.append(
            {
                "host": host,
                "ip": ip,
                "rssi": rssi,
                "parent_router_mac": parent,
            }
        )

    rows.sort(key=lambda r: (r["parent_router_mac"], r["ip"], r["host"]))
    return rows


def render_hosts_text_table(rows: List[Dict[str, str]]) -> str:
    headers = ["Host", "IP", "RSSI", "Router/AP (parent MAC)"]
    if not rows:
        return "No devices.\n"

    w0 = max(len(headers[0]), *(len(r["host"]) for r in rows))
    w1 = max(len(headers[1]), *(len(r["ip"]) for r in rows))
    w2 = max(len(headers[2]), *(len(r["rssi"]) for r in rows))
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
            f"| {r['host'].ljust(w0)} | {r['ip'].ljust(w1)} | {r['rssi'].ljust(w2)} | {r['parent_router_mac'].ljust(w3)} |"
        )
    out.append(line())
    out.append("")
    return "\n".join(out)


# ----------------------------
# Existing commands
# ----------------------------

def cmd_get_topology(router: HuaweiRouter, _args: argparse.Namespace) -> int:
    topo = router.get_topology()
    print(json.dumps(topo, ensure_ascii=False))
    return 0


def cmd_topology_table(router: HuaweiRouter, args: argparse.Namespace) -> int:
    topo = router.get_topology()
    if not isinstance(topo, list) or not all(isinstance(x, dict) for x in topo):
        print("WARN: topology response is not a list of objects", file=sys.stderr)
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

    # text
    print(render_text_table(rows), end="")
    return 0


def cmd_hosts_table(router: HuaweiRouter, args: argparse.Namespace) -> int:
    hosts = router.get_hosts_info()

    mac_to_parent: Dict[str, str] = {}
    if not args.no_topology:
        topo = router.get_topology()
        if isinstance(topo, list) and all(isinstance(x, dict) for x in topo):
            trows = topology_rows(topo)
            for tr in trows:
                mac_to_parent[_mac_norm(tr.get("mac"))] = _s(tr.get("parent_router_mac"), "-")
        else:
            print("WARN: topology response is not a list of objects; parent router will be '-'", file=sys.stderr)

    rows = hostinfo_rows(hosts, mac_to_parent)

    if args.format == "json":
        payload = {"router": args.router, "count": len(rows), "rows": rows}
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0

    print(render_hosts_text_table(rows), end="")
    return 0


def cmd_check_eth_ports(router: HuaweiRouter, _args: argparse.Namespace) -> int:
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

    prefix = "OK:" if exit_code == 0 else "WARN:"
    print(
        f"{prefix} High speed:{' '.join(high_speed_ports)} "
        f"Low speed:{' '.join(low_speed_ports)} Inactive:{' '.join(inactive_ports)}"
    )
    return exit_code


def cmd_check_repeater_signal(router: HuaweiRouter, args: argparse.Namespace) -> int:
    threshold = args.threshold
    state = router.get_repeater_state()
    if not state or state.get("signal", "") == "":
        print("OK: not a repeater")
        return 0

    signal = state.get("signal")
    if isinstance(signal, (int, float)) and signal < threshold:
        print(f"WARN: Repeater signal weak {signal}. Threshold={threshold}")
        return 1

    print(f"OK: Repeater signal normal {signal}. Threshold={threshold}")
    return 0


def cmd_check_repeater_radio(router: HuaweiRouter, args: argparse.Namespace) -> int:
    desired = args.state
    state = router.get_repeater_state()
    if not state or state.get("signal", "") == "":
        print("OK: not a repeater")
        return 0

    actual = state.get("radio")
    if actual != desired:
        print(f"WARN: Repeater radio state not equals to {desired} (Actual={actual})")
        return 1

    print(f"OK: Repeater radio state = {desired}")
    return 0


def cmd_check_repeater_ssid(router: HuaweiRouter, args: argparse.Namespace) -> int:
    desired = args.ssid
    state = router.get_repeater_state()
    if not state:
        print("WARN: failed to read repeater state")
        return 1

    if state.get("Wlan24SSID") != desired:
        print(f"WARN: Wlan24SSID not equals to {desired} - {state.get('Wlan24SSID')}")
        return 1
    if state.get("Wlan5SSID") != desired:
        print(f"WARN: Wlan5SSID not equals to {desired} - {state.get('Wlan5SSID')}")
        return 1

    print(f"OK: SSID matches {desired}")
    return 0


def cmd_set_mac_filter(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        router.set_mac_filter(
            blacklist=(args.policy == "black"),
            hostname=args.host,
            mac_address=args.mac,
            preserve_existing=(not args.replace),
        )
        action = "blacklisted" if args.policy == "black" else "whitelisted"
        print(f"OK: {action} {args.host} {args.mac}@{args.router}")
        return 0
    except Exception as e:
        action = "blacklist" if args.policy == "black" else "whitelist"
        print(f"WARN: failed to {action} {args.host} {args.mac}@{args.router}: {e}")
        return 1


def cmd_set_radio(router: HuaweiRouter, args: argparse.Namespace) -> int:
    def parse_bool_flag(v):
        if v is None:
            return None
        if v.lower() in ("true", "1", "yes", "on"):
            return True
        if v.lower() in ("false", "0", "no", "off"):
            return False
        raise ValueError("must be one of: true/false/1/0/yes/no/on/off")

    try:
        router.set_radio_mode(
            enable_2g=parse_bool_flag(args.enable_2g),
            enable_5g=parse_bool_flag(args.enable_5g),
            init_enable_2g=parse_bool_flag(args.init_enable_2g),
            init_enable_5g=parse_bool_flag(args.init_enable_5g),
        )
        print("OK: radio settings applied")
        return 0
    except Exception as e:
        print(f"WARN: failed to set radio: {e}")
        return 1


def cmd_set_ssid(router: HuaweiRouter, args: argparse.Namespace) -> int:
    try:
        router.set_ssid(
            ssid=args.ssid,
            channel_2g=args.channel_2g,
            channel_5g=args.channel_5g,
            username=args.user,
        )
        print(f"OK: SSID set to {args.ssid}")
        return 0
    except Exception as e:
        print(f"WARN: failed to set SSID: {e}")
        return 1


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog=os.path.basename(sys.argv[0]))
    p.add_argument("router", help="Router hostname or IP (e.g. 192.168.3.1)")
    p.add_argument("--user", default=env_default("HUAWEI_USER", "admin"), help="Router username (env: HUAWEI_USER)")
    p.add_argument("--password", default=env_default("HUAWEI_PASS", ""), help="Router password (env: HUAWEI_PASS)")
    p.add_argument("--timeout", type=float, default=float(env_default("HUAWEI_TIMEOUT", "10")), help="HTTP timeout seconds")

    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("get_topology", help="Print topology JSON")

    # Formatted topology output
    s = sub.add_parser("topology_table", help="Print host->router/AP topology as table")
    s.add_argument(
        "-f",
        "--format",
        choices=["text", "json", "html"],
        default="text",
        help="Output format (default: text)",
    )

    # New: hosts table from HostInfo
    s = sub.add_parser("hosts_table", help="Print hosts from /api/system/HostInfo as table")
    s.add_argument(
        "-f",
        "--format",
        choices=["text", "json"],
        default="text",
        help="Output format (default: text)",
    )
    s.add_argument(
        "--no-topology",
        action="store_true",
        help="Do not query topology to infer parent router/AP",
    )

    sub.add_parser("check_eth_ports", help="Check ethernet ports speed/status")

    s = sub.add_parser("check_repeater_signal", help="Check repeater RSSI/signal")
    s.add_argument("--threshold", type=int, default=-80)

    s = sub.add_parser("check_repeater_radio", help="Check repeater radio state equals desired")
    s.add_argument("state", help="Desired radio state value (as returned by API)")

    s = sub.add_parser("check_repeater_ssid", help="Check repeater SSID matches desired")
    s.add_argument("ssid", help="Desired SSID")

    s = sub.add_parser("set_mac_filter", help="Add/update MAC filter entry")
    s.add_argument("policy", choices=["white", "black"], help="white=allowlist, black=denylist")
    s.add_argument("host", help="Host name label")
    s.add_argument("mac", help="MAC address (aa:bb:cc:dd:ee:ff)")
    s.add_argument("--replace", action="store_true", help="Replace list instead of preserving existing")

    s = sub.add_parser("set_radio", help="Enable/disable radios")
    s.add_argument("--enable-2g", dest="enable_2g", default=None, help="true/false")
    s.add_argument("--enable-5g", dest="enable_5g", default=None, help="true/false")
    s.add_argument("--init-enable-2g", dest="init_enable_2g", default=None, help="true/false")
    s.add_argument("--init-enable-5g", dest="init_enable_5g", default=None, help="true/false")

    s = sub.add_parser("set_ssid", help="Set SSID for both 2.4G and 5G")
    s.add_argument("ssid", help="New SSID")
    s.add_argument("--channel-2g", type=int, default=6)
    s.add_argument("--channel-5g", type=int, default=36)

    return p


def main() -> int:
    args = build_parser().parse_args()

    if not args.password:
        print("WARN: password is empty. Provide --password or set HUAWEI_PASS.", file=sys.stderr)
        return 1

    router = HuaweiRouter(args.router, timeout=args.timeout, verify_tls=False)

    try:
        router.login(args.user, args.password)
    except HuaweiRouterError as e:
        print(f"WARN: login failed: {e}")
        return 1
    except Exception as e:
        print(f"WARN: unexpected error during login: {e}")
        return 1

    try:
        if args.cmd == "get_topology":
            return cmd_get_topology(router, args)
        if args.cmd == "topology_table":
            return cmd_topology_table(router, args)
        if args.cmd == "hosts_table":
            return cmd_hosts_table(router, args)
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
        if args.cmd == "set_radio":
            return cmd_set_radio(router, args)
        if args.cmd == "set_ssid":
            return cmd_set_ssid(router, args)
    except HuaweiRouterError as e:
        print(f"WARN: API error: {e}")
        return 1

    print("WARN: unknown command")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())