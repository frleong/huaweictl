#!/usr/bin/python3
# coding=utf-8

"""
Huawei router control library

Changes (SSL support + accept self-signed):
- Supports both http:// and https:// base URLs
- Can auto-detect https by trying https first (optional)
- Can disable TLS certificate verification (verify=False) to accept self-signed certs
- Avoids redirect-induced SSL verification failures by using the correct scheme
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Union

import hashlib
import hmac
import requests
from Crypto import Random
from lxml import etree


class HuaweiRouterError(RuntimeError):
    """Raised when router API returns an error or an unexpected response."""


@dataclass
class Csrf:
    param: str = ""
    token: str = ""


def _ensure_bool_or_none(x: Any, name: str) -> Optional[bool]:
    if x is None:
        return None
    if isinstance(x, bool):
        return x
    raise TypeError(f"{name} must be bool or None, got {type(x)!r}")


def _normalize_mac(mac: str) -> str:
    """
    Normalize a MAC address to lower-case colon-separated format if possible.
    Accepts already normalized values; minimally validates.
    """
    if not isinstance(mac, str):
        raise TypeError("mac must be a string")
    m = mac.strip().lower().replace("-", ":")
    parts = m.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    for p in parts:
        int(p, 16)  # raises if not hex
    return ":".join(parts)


WlanFilterEnhance = Union[Dict[str, Any], List[Dict[str, Any]]]


class HuaweiRouter:
    """
    Huawei router API client.

    SSL/TLS:
      - Set scheme="https" to force HTTPS
      - Set verify_tls=False to accept self-signed/untrusted certs
      - Set auto_https=True (default) to try https first, then http
    """

    def __init__(
        self,
        hostname: str,
        *,
        scheme: Optional[str] = None,           # "http" or "https" or None(auto)
        auto_https: bool = True,
        verify_tls: bool = True,                # set False to accept self-signed certs
        session: Optional[requests.Session] = None,
        timeout: float = 10.0,
        user_agent: str = "huaweictl/2.1",
    ) -> None:
        self._hostname = hostname
        self._timeout = timeout
        self._user_agent = user_agent
        self._verify_tls = verify_tls
        self._auto_https = auto_https

        if scheme is not None:
            if scheme not in ("http", "https"):
                raise ValueError("scheme must be 'http', 'https', or None")
            self._base_url = f"{scheme}://{hostname}"
        else:
            self._base_url = f"https://{hostname}" if auto_https else f"http://{hostname}"

        self._session: requests.Session = session or requests.Session()
        self._csrf = Csrf()

        if not verify_tls:
            try:
                import urllib3

                urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
            except Exception:
                pass

    # ----------------------------
    # Low-level helpers
    # ----------------------------

    @property
    def headers(self) -> Dict[str, str]:
        return {
            "Origin": self._base_url,
            "Referer": f"{self._base_url}/html/index.html",
            "User-Agent": self._user_agent,
            "X-Requested-With": "XMLHttpRequest",
            "_ResponseFormat": "JSON",
            "Content-Type": "application/json;charset=UTF-8",
            "Accept": "application/json, text/javascript, */*; q=0.01",
            "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
            "Connection": "keep-alive",
        }

    def _update_csrf_from_html(self, html_text: str) -> None:
        tree = etree.HTML(html_text)
        param = tree.xpath("//meta[@name='csrf_param']/@content")
        token = tree.xpath("//meta[@name='csrf_token']/@content")
        if not param or not token:
            raise HuaweiRouterError("Failed to extract CSRF tokens from HTML")
        self._csrf.param = param[0]
        self._csrf.token = token[0]

    def _update_csrf_from_json(self, obj: Dict[str, Any]) -> None:
        if "csrf_param" in obj and "csrf_token" in obj:
            self._csrf.param = obj["csrf_param"]
            self._csrf.token = obj["csrf_token"]

    @staticmethod
    def _coerce_int_maybe(x: Any) -> Optional[int]:
        if x is None:
            return None
        if isinstance(x, bool):
            return int(x)
        if isinstance(x, int):
            return x
        if isinstance(x, float) and x.is_integer():
            return int(x)
        if isinstance(x, str):
            s = x.strip()
            if s == "":
                return None
            try:
                return int(s, 10)
            except Exception:
                return None
        return None

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[Dict[str, Any]] = None,
        expect_json: bool = True,
        check_error: bool = True,
        allow_redirects: bool = True,
    ) -> Any:
        url = f"{self._base_url}{path}"
        r = self._session.request(
            method=method,
            url=url,
            headers=self.headers,
            json=json_body,
            timeout=self._timeout,
            verify=self._verify_tls,
            allow_redirects=allow_redirects,
        )
        r.raise_for_status()

        if not expect_json:
            return r.text

        try:
            obj = r.json()
        except Exception as e:
            raise HuaweiRouterError(
                f"Expected JSON response from {path}, got: {r.text[:200]!r}"
            ) from e

        if isinstance(obj, dict):
            self._update_csrf_from_json(obj)

            if check_error:
                if "err" in obj:
                    v = self._coerce_int_maybe(obj.get("err"))
                    if v is not None and v != 0:
                        raise HuaweiRouterError(f"API error from {path}: {obj}")
                if "errcode" in obj:
                    v = self._coerce_int_maybe(obj.get("errcode"))
                    if v is not None and v != 0:
                        raise HuaweiRouterError(f"API error from {path}: {obj}")

        return obj

    def _get_json(self, path: str) -> Any:
        return self._request("GET", path, json_body=None, expect_json=True, check_error=False)

    def _post_json(self, path: str, data: Dict[str, Any]) -> Dict[str, Any]:
        payload = {
            "csrf": {"csrf_param": self._csrf.param, "csrf_token": self._csrf.token},
            "data": data,
        }
        obj = self._request("POST", path, json_body=payload, expect_json=True, check_error=True)
        if not isinstance(obj, dict):
            raise HuaweiRouterError(f"Unexpected response type from {path}: {type(obj)!r}")
        return obj

    @staticmethod
    def _pbkdf2_sha256(password: bytes, salt: bytes, iterations: int) -> bytes:
        return hashlib.pbkdf2_hmac("sha256", password, salt, iterations)

    # ----------------------------
    # Login (two-step)
    # ----------------------------

    def fetch_csrf(self) -> None:
        last_err: Optional[Exception] = None

        candidates = [self._base_url]
        if self._auto_https:
            https_url = f"https://{self._hostname}"
            http_url = f"http://{self._hostname}"
            candidates = [https_url, http_url]

        for base in candidates:
            self._base_url = base
            try:
                text = self._request(
                    "GET",
                    "/html/index.html",
                    json_body=None,
                    expect_json=False,
                    allow_redirects=True,
                )
                self._update_csrf_from_html(text)
                return
            except requests.exceptions.SSLError as e:
                last_err = e
                continue
            except requests.RequestException as e:
                last_err = e
                continue
            except HuaweiRouterError as e:
                last_err = e
                continue

        raise HuaweiRouterError(f"Failed to fetch CSRF from router using {candidates}: {last_err}")

    def login(self, username: str, password: str) -> bool:
        self.fetch_csrf()

        firstnonce_str = Random.get_random_bytes(32).hex()

        step1 = self._post_json(
            "/api/system/user_login_nonce",
            {"username": username, "firstnonce": firstnonce_str},
        )

        try:
            salt = bytes.fromhex(step1["salt"])
            servernonce = step1["servernonce"]
            iterations = int(step1["iterations"])
        except Exception as e:
            raise HuaweiRouterError(f"Malformed login nonce response: {step1}") from e

        auth_msg = f"{firstnonce_str},{servernonce},{servernonce}".encode("utf-8")
        salted_password = self._pbkdf2_sha256(password.encode("utf-8"), salt, iterations)

        client_key = hmac.new(b"Client Key", salted_password, hashlib.sha256).digest()
        stored_key = hashlib.sha256(client_key).digest()
        client_signature = hmac.new(auth_msg, stored_key, hashlib.sha256).digest()

        proof_bytes = bytes(a ^ b for a, b in zip(client_key, client_signature))
        clientproof_hex = proof_bytes.hex()

        self._post_json(
            "/api/system/user_login_proof",
            {"finalnonce": servernonce, "clientproof": clientproof_hex},
        )

        return True

    # ----------------------------
    # API methods
    # ----------------------------

    def get_port_mode(self) -> Optional[str]:
        obj = self._get_json("/api/app/ethportmode")
        if isinstance(obj, dict) and "Mode" in obj:
            return obj["Mode"]
        return None

    def set_port_mode(self, mode: str) -> bool:
        self._post_json("/api/app/ethportmode", {"Mode": mode})
        return True

    def get_repeater_state(self) -> Optional[Dict[str, Any]]:
        obj = self._get_json("/api/ntwk/repeaterstate")
        return obj if isinstance(obj, dict) else None

    def get_eth_negotiation(self) -> Optional[Dict[str, Any]]:
        obj = self._get_json("/api/ntwk/ethnegotiation")
        return obj if isinstance(obj, dict) else None

    def get_topology(self) -> Any:
        return self._get_json("/api/device/topology")

    def get_hosts_info(self) -> List[Dict[str, Any]]:
        obj = self._get_json("/api/system/HostInfo")
        if not isinstance(obj, list) or not all(isinstance(x, dict) for x in obj):
            raise HuaweiRouterError(f"Unexpected /api/system/HostInfo response: {obj!r}")
        return obj

    def get_wlan_radio(self) -> Dict[str, Any]:
        obj = self._get_json("/api/ntwk/wlanradio")
        if not isinstance(obj, dict):
            raise HuaweiRouterError(f"Unexpected /api/ntwk/wlanradio response: {obj!r}")
        return obj

    def set_radio_mode(
        self,
        *,
        enable_2g: Optional[bool] = None,
        enable_5g: Optional[bool] = None,
        init_enable_2g: Optional[bool] = None,
        init_enable_5g: Optional[bool] = None,
        power_mode: Optional[Any] = None,
        wlan_mode: Optional[Any] = None,
    ) -> bool:
        enable_2g = _ensure_bool_or_none(enable_2g, "enable_2g")
        enable_5g = _ensure_bool_or_none(enable_5g, "enable_5g")
        init_enable_2g = _ensure_bool_or_none(init_enable_2g, "init_enable_2g")
        init_enable_5g = _ensure_bool_or_none(init_enable_5g, "init_enable_5g")

        current = self.get_wlan_radio()

        data = {
            "Enable2G": current.get("Enable2G") if enable_2g is None else enable_2g,
            "Enable5G": current.get("Enable5G") if enable_5g is None else enable_5g,
            "InitEnable2G": current.get("InitEnable2G") if init_enable_2g is None else init_enable_2g,
            "InitEnable5G": current.get("InitEnable5G") if init_enable_5g is None else init_enable_5g,
            "PowerMode": current.get("PowerMode") if power_mode is None else power_mode,
            "WLANMode": current.get("WLANMode") if wlan_mode is None else wlan_mode,
        }

        self._post_json("/api/ntwk/wlanradio", data)
        return True

    # ----------------------------
    # MAC filter (schema-flexible)
    # ----------------------------

    def get_wlan_filter_enhance(self) -> WlanFilterEnhance:
        """
        Firmware variations observed:
          - dict schema: {"config2g": {...}, "config5g": {...}, ...}
          - list schema: [{...2.4GHz...}, {...5GHz...}]
        """
        obj = self._get_json("/api/ntwk/wlanfilterenhance")
        if isinstance(obj, dict):
            return obj
        if isinstance(obj, list) and all(isinstance(x, dict) for x in obj):
            return obj
        raise HuaweiRouterError(f"Unexpected /api/ntwk/wlanfilterenhance response: {obj!r}")

    @staticmethod
    def _upsert_mac_list(
        entries: List[Dict[str, Any]],
        hostname: str,
        mac: str,
    ) -> List[Dict[str, Any]]:
        mac_n = _normalize_mac(mac)
        out: List[Dict[str, Any]] = []
        replaced = False
        for e in entries or []:
            if isinstance(e, dict):
                m = e.get("MACAddress")
                try:
                    if isinstance(m, str) and _normalize_mac(m) == mac_n:
                        out.append({"HostName": hostname, "MACAddress": mac_n})
                        replaced = True
                        continue
                except Exception:
                    pass
            out.append(e)
        if not replaced:
            out.append({"HostName": hostname, "MACAddress": mac_n})
        return out

    @staticmethod
    def _extract_band_lists(band_obj: Dict[str, Any]) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]], str, str]:
        """
        Return (blacklist, whitelist, id, freq) from either key style.

        Key styles:
          - BMacFilters / WMacFilters
          - BMACAddresses / WMACAddresses
        """
        bid = str(band_obj.get("ID", "") or "")
        freq = str(band_obj.get("FrequencyBand", "") or "")

        b = band_obj.get("BMacFilters")
        w = band_obj.get("WMacFilters")
        if not isinstance(b, list):
            b = band_obj.get("BMACAddresses")
        if not isinstance(w, list):
            w = band_obj.get("WMACAddresses")

        b_list = b if isinstance(b, list) else []
        w_list = w if isinstance(w, list) else []
        # ensure dict elements
        b_list = [x for x in b_list if isinstance(x, dict)]
        w_list = [x for x in w_list if isinstance(x, dict)]
        return b_list, w_list, bid, freq

    def set_mac_filter(
        self,
        *,
        blacklist: bool,
        hostname: str,
        mac_address: str,
        preserve_existing: bool = True,
    ) -> bool:
        current = self.get_wlan_filter_enhance()
        mac_n = _normalize_mac(mac_address)
        entry = {"HostName": hostname, "MACAddress": mac_n}

        # --- Case A: list schema (your router) ---
        if isinstance(current, list):
            new_list: List[Dict[str, Any]] = []
            for band in current:
                if not isinstance(band, dict):
                    continue

                b_list, w_list, bid, freq = self._extract_band_lists(band)

                if preserve_existing:
                    if blacklist:
                        b_list = self._upsert_mac_list(b_list, hostname, mac_n)
                    else:
                        w_list = self._upsert_mac_list(w_list, hostname, mac_n)
                else:
                    if blacklist:
                        b_list = [entry]
                        w_list = []
                    else:
                        w_list = [entry]
                        b_list = []

                # Keep original object but overwrite the relevant keys.
                # Prefer the key style already present on this firmware.
                out_band = dict(band)
                if "BMACAddresses" in out_band or "WMACAddresses" in out_band:
                    out_band["BMACAddresses"] = b_list
                    out_band["WMACAddresses"] = w_list
                else:
                    out_band["BMacFilters"] = b_list
                    out_band["WMacFilters"] = w_list

                out_band["MACAddressControlEnabled"] = True
                out_band["MacFilterPolicy"] = int(out_band.get("MacFilterPolicy", 0) or 0)
                if bid:
                    out_band["ID"] = bid
                if freq:
                    out_band["FrequencyBand"] = freq

                new_list.append(out_band)

            # If firmware returned empty list, fall back to creating both bands like the other schema
            if not new_list:
                new_list = [
                    {
                        "ID": "InternetGatewayDevice.X_Config.Wifi.Radio.1.Ssid.1.",
                        "FrequencyBand": "2.4GHz",
                        "MACAddressControlEnabled": True,
                        "MacFilterPolicy": 0,
                        "BMACAddresses": [entry] if blacklist else [],
                        "WMACAddresses": [entry] if not blacklist else [],
                    },
                    {
                        "ID": "InternetGatewayDevice.X_Config.Wifi.Radio.2.Ssid.1.",
                        "FrequencyBand": "5GHz",
                        "MACAddressControlEnabled": True,
                        "MacFilterPolicy": 0,
                        "BMACAddresses": [entry] if blacklist else [],
                        "WMACAddresses": [entry] if not blacklist else [],
                    },
                ]

            self._post_json("/api/ntwk/wlanfilterenhance", {"bands": new_list})
            return True

        # --- Case B: dict schema (older/newer firmwares) ---
        assert isinstance(current, dict)

        def build_band_config(band_id: str, freq: str, band_obj: Optional[Dict[str, Any]]) -> Dict[str, Any]:
            band_obj = band_obj or {}
            b_list, w_list, _bid, _freq = self._extract_band_lists(band_obj)

            if preserve_existing:
                if blacklist:
                    b_list = self._upsert_mac_list(b_list, hostname, mac_n)
                else:
                    w_list = self._upsert_mac_list(w_list, hostname, mac_n)
            else:
                if blacklist:
                    b_list = [entry]
                    w_list = []
                else:
                    w_list = [entry]
                    b_list = []

            # In dict-schema post we keep the original keys used by this code path:
            return {
                "ID": band_id,
                "FrequencyBand": freq,
                "MACAddressControlEnabled": True,
                "MacFilterPolicy": 0,
                "BMacFilters": b_list,
                "WMacFilters": w_list,
            }

        config2g = current.get("config2g") if isinstance(current.get("config2g"), dict) else None
        config5g = current.get("config5g") if isinstance(current.get("config5g"), dict) else None

        post_data = {
            "config2g": build_band_config(
                "InternetGatewayDevice.X_Config.Wifi.Radio.1.Ssid.1.",
                "2.4GHz",
                config2g,
            ),
            "config5g": build_band_config(
                "InternetGatewayDevice.X_Config.Wifi.Radio.2.Ssid.1.",
                "5GHz",
                config5g,
            ),
        }

        self._post_json("/api/ntwk/wlanfilterenhance", post_data)
        return True

    # ----------------------------
    # SSID
    # ----------------------------

    def set_ssid(
        self,
        *,
        ssid: str,
        channel_2g: int = 6,
        channel_5g: int = 36,
        enable: bool = True,
        advertisement: int = 1,
        wmm: bool = True,
        dbho_enable: bool = True,
        sync_wifi_pwd: int = 1,
        username: str = "admin",
    ) -> bool:
        data = {
            "action": "SsidSettings",
            "data": {
                "config2g": {
                    "ID": "InternetGatewayDevice.X_Config.Wifi.Radio.1.Ssid.1.",
                    "ssid": ssid,
                    "ssidenable": enable,
                    "beacontype": "11i",
                    "wpaencmode": "AES",
                    "notsetwebpassword": True,
                    "channel": int(channel_2g),
                    "wmm": bool(wmm),
                    "advertisement": int(advertisement),
                },
                "config5g": {
                    "ID": "InternetGatewayDevice.X_Config.Wifi.Radio.2.Ssid.1.",
                    "ssid": ssid,
                    "ssidenable": enable,
                    "beacontype": "11i",
                    "wpaencmode": "AES",
                    "channel": int(channel_5g),
                    "wmm": bool(wmm),
                    "advertisement": int(advertisement),
                },
                "setGuestSsid": False,
                "DbhoEnable": bool(dbho_enable),
                "SyncWifiPwd": int(sync_wifi_pwd),
                "oldPwd": "",
                "username": username,
                "wifiCompatEnable": False,
            },
        }

        self._post_json("/api/ntwk/WlanGuideBasic?type=notshowpassall", data)
        return True