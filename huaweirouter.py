#!/usr/bin/python3
# coding=utf-8

"""
Huawei router control library

Changes (SSL support + accept self-signed):
- Supports both http:// and https:// base URLs
- Can auto-detect https by trying https first (optional)
- Can disable TLS certificate verification (verify=False) to accept self-signed certs
- Avoids redirect-induced SSL verification failures by using the correct scheme

MAC filter note (important for your firmware):
- GET /api/ntwk/wlanfilterenhance may return a LIST schema (BMACAddresses/WMACAddresses)
- But POST must use the GUI DICT schema:
    data: {config2g:{BMacFilters/WMacFilters...}, config5g:{...}}
  Otherwise the router may return 200 but silently ignore the update.

This version ALWAYS POSTS the GUI dict schema for MAC filters.

WLAN radio note:
- POST /api/ntwk/wlanradio may require the full payload including:
    Enable2G, Enable5G, InitEnable2G, InitEnable5G, PowerMode, WLANMode
- Some firmwares also expect ConfigTool="PC"
- After changing radio flags, this client verifies success by reading back GET /api/ntwk/wlanradio
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Union, Tuple

import hashlib
import hmac
import json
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
    Normalize a MAC address to colon-separated format and validate.
    IMPORTANT: Your firmware rejects lowercase MACs in wlanfilterenhance, so we output UPPERCASE.
    """
    if not isinstance(mac, str):
        raise TypeError("mac must be a string")
    m = mac.strip().lower().replace("-", ":")
    parts = m.split(":")
    if len(parts) != 6 or any(len(p) != 2 for p in parts):
        raise ValueError(f"Invalid MAC address: {mac!r}")
    for p in parts:
        int(p, 16)  # raises if not hex
    return ":".join(parts).upper()


WlanFilterEnhance = Union[Dict[str, Any], List[Dict[str, Any]]]


@dataclass
class MacEntry:
    HostName: str
    MACAddress: str  # normalized uppercase

    @staticmethod
    def from_dict(d: Dict[str, Any]) -> Optional["MacEntry"]:
        if not isinstance(d, dict):
            return None
        mac = d.get("MACAddress")
        if not isinstance(mac, str) or not mac.strip():
            return None
        host = d.get("HostName")
        try:
            mac_n = _normalize_mac(mac)
        except Exception:
            # keep raw but still return something useful
            mac_n = mac.strip()
        return MacEntry(
            HostName=host.strip() if isinstance(host, str) else "",
            MACAddress=mac_n,
        )

    def to_dict(self) -> Dict[str, str]:
        return {"HostName": self.HostName, "MACAddress": self.MACAddress}


@dataclass
class BandConfig:
    """
    GUI POST schema for one band:
      - BMacFilters / WMacFilters are list[{"HostName","MACAddress"}]
      - ID / FrequencyBand required
      - MACAddressControlEnabled / MacFilterPolicy required-ish
    """
    ID: str
    FrequencyBand: str  # "2.4GHz" or "5GHz"
    MACAddressControlEnabled: bool = True
    MacFilterPolicy: int = 0
    BMacFilters: List[MacEntry] = field(default_factory=list)
    WMacFilters: List[MacEntry] = field(default_factory=list)

    def ensure_required(self, key: str) -> None:
        if not self.ID.strip():
            self.ID = (
                "InternetGatewayDevice.X_Config.Wifi.Radio.1.Ssid.1."
                if key == "config2g"
                else "InternetGatewayDevice.X_Config.Wifi.Radio.2.Ssid.1."
            )
        if not self.FrequencyBand.strip():
            self.FrequencyBand = "2.4GHz" if key == "config2g" else "5GHz"

    def upsert(self, *, blacklist: bool, entry: MacEntry) -> None:
        target = self.BMacFilters if blacklist else self.WMacFilters
        mac_n = _normalize_mac(entry.MACAddress)
        replaced = False
        out: List[MacEntry] = []
        for e in target:
            if _normalize_mac(e.MACAddress) == mac_n:
                out.append(MacEntry(HostName=entry.HostName, MACAddress=mac_n))
                replaced = True
            else:
                out.append(e)
        if not replaced:
            out.append(MacEntry(HostName=entry.HostName, MACAddress=mac_n))
        if blacklist:
            self.BMacFilters = out
        else:
            self.WMacFilters = out

    def remove(self, *, blacklist: bool, mac: str) -> bool:
        target = self.BMacFilters if blacklist else self.WMacFilters
        mac_n = _normalize_mac(mac)
        new = [e for e in target if _normalize_mac(e.MACAddress) != mac_n]
        changed = len(new) != len(target)
        if blacklist:
            self.BMacFilters = new
        else:
            self.WMacFilters = new
        return changed

    def replace_with_single(self, *, blacklist: bool, entry: MacEntry) -> None:
        if blacklist:
            self.BMacFilters = [entry]
            self.WMacFilters = []
        else:
            self.WMacFilters = [entry]
            self.BMacFilters = []

    def to_gui_dict(self) -> Dict[str, Any]:
        return {
            "BMacFilters": [e.to_dict() for e in self.BMacFilters],
            "WMacFilters": [e.to_dict() for e in self.WMacFilters],
            "ID": self.ID,
            "FrequencyBand": self.FrequencyBand,
            "MACAddressControlEnabled": bool(self.MACAddressControlEnabled),
            "MacFilterPolicy": int(self.MacFilterPolicy),
        }


@dataclass
class MacFilterConfig:
    config2g: BandConfig
    config5g: BandConfig

    def to_gui_payload(self) -> Dict[str, Any]:
        # ALWAYS GUI dict schema for POST
        self.config2g.ensure_required("config2g")
        self.config5g.ensure_required("config5g")
        return {
            "config2g": self.config2g.to_gui_dict(),
            "config5g": self.config5g.to_gui_dict(),
        }


class HuaweiRouter:
    """
    Huawei router API client.

    SSL/TLS:
      - Set scheme="https" to force HTTPS
      - Set verify_tls=False to accept self-signed/untrusted certs
      - Set auto_https=True (default) to try https first, then http

    Debug:
      - debug=True prints request/response dumps
      - debug_max_body limits printed response/request bodies (chars)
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
        debug: bool = False,
        debug_max_body: int = 4000,
    ) -> None:
        self._hostname = hostname
        self._timeout = timeout
        self._user_agent = user_agent
        self._verify_tls = verify_tls
        self._auto_https = auto_https

        self._debug = bool(debug)
        self._debug_max_body = int(debug_max_body)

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
    # Debug helpers
    # ----------------------------

    def _dbg(self, s: str) -> None:
        if self._debug:
            print(s)

    def _dbg_json(self, obj: Any) -> str:
        try:
            return json.dumps(obj, ensure_ascii=False, indent=2)
        except Exception:
            return repr(obj)

    def _dbg_trunc(self, s: str) -> str:
        if not isinstance(s, str):
            s = repr(s)
        if self._debug_max_body > 0 and len(s) > self._debug_max_body:
            return s[: self._debug_max_body] + "\n<...truncated...>"
        return s

    @staticmethod
    def _dbg_redact_headers(headers: Dict[str, str]) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for k, v in (headers or {}).items():
            if k.lower() in ("authorization", "proxy-authorization"):
                out[k] = "<redacted>"
            else:
                out[k] = v
        return out

    def _dbg_request(self, method: str, url: str, headers: Dict[str, str], json_body: Any) -> None:
        if not self._debug:
            return
        self._dbg("\n===== REQUEST =====")
        self._dbg(f"{method} {url}")
        self._dbg("Headers:")
        self._dbg(self._dbg_json(self._dbg_redact_headers(headers)))
        if json_body is None:
            self._dbg("JSON: <none>")
        else:
            self._dbg("JSON:")
            self._dbg(self._dbg_trunc(self._dbg_json(json_body)))

    def _dbg_response(self, r: requests.Response) -> None:
        if not self._debug:
            return
        self._dbg("\n===== RESPONSE =====")
        self._dbg(f"Status: {r.status_code}")
        self._dbg(f"Content-Type: {r.headers.get('Content-Type', '')}")
        self._dbg("Body:")
        self._dbg(self._dbg_trunc(r.text))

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

    def _raise_if_api_error(self, path: str, obj: Dict[str, Any]) -> None:
        """
        Unified API error detection.

        Some firmwares return errcode=0 but include error markers like:
          {"Wlan.Filter":"BMacAddr_err"}
        """
        # classic numeric codes
        if "err" in obj:
            v = self._coerce_int_maybe(obj.get("err"))
            if v is not None and v != 0:
                raise HuaweiRouterError(f"API error from {path}: {obj}")
        if "errcode" in obj:
            v = self._coerce_int_maybe(obj.get("errcode"))
            if v is not None and v != 0:
                raise HuaweiRouterError(f"API error from {path}: {obj}")

        # string error markers
        for k in ("Wlan.Filter", "Wlan.Filter.errno", "Wlan.Filter.Error"):
            if k in obj:
                val = obj.get(k)
                if isinstance(val, str) and val.strip() and val.strip() not in ("0", "OK", "Ok", "ok"):
                    raise HuaweiRouterError(f"API error from {path}: {k}={val!r} full={obj}")
                if isinstance(val, (int, float)) and int(val) != 0:
                    raise HuaweiRouterError(f"API error from {path}: {k}={val!r} full={obj}")

    def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Optional[Any] = None,
        expect_json: bool = True,
        check_error: bool = True,
        allow_redirects: bool = True,
    ) -> Any:
        url = f"{self._base_url}{path}"

        self._dbg_request(method, url, self.headers, json_body)

        r = self._session.request(
            method=method,
            url=url,
            headers=self.headers,
            json=json_body,
            timeout=self._timeout,
            verify=self._verify_tls,
            allow_redirects=allow_redirects,
        )

        self._dbg_response(r)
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
                self._raise_if_api_error(path, obj)

        return obj

    def _get_json(self, path: str) -> Any:
        return self._request("GET", path, json_body=None, expect_json=True, check_error=False)

    def _post_json(self, path: str, data: Any) -> Dict[str, Any]:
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
            candidates = [f"https://{self._hostname}", f"http://{self._hostname}"]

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
            except (requests.exceptions.SSLError, requests.RequestException, HuaweiRouterError) as e:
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
            "ConfigTool": "PC",
        }

        self._post_json("/api/ntwk/wlanradio", data)

        verify = self.get_wlan_radio()

        if enable_2g is not None and verify.get("Enable2G") != enable_2g:
            raise HuaweiRouterError(
                f"Enable2G verification failed: requested={enable_2g}, actual={verify.get('Enable2G')}, response={verify}"
            )
        if enable_5g is not None and verify.get("Enable5G") != enable_5g:
            raise HuaweiRouterError(
                f"Enable5G verification failed: requested={enable_5g}, actual={verify.get('Enable5G')}, response={verify}"
            )
        if init_enable_2g is not None and verify.get("InitEnable2G") != init_enable_2g:
            raise HuaweiRouterError(
                f"InitEnable2G verification failed: requested={init_enable_2g}, actual={verify.get('InitEnable2G')}, response={verify}"
            )
        if init_enable_5g is not None and verify.get("InitEnable5G") != init_enable_5g:
            raise HuaweiRouterError(
                f"InitEnable5G verification failed: requested={init_enable_5g}, actual={verify.get('InitEnable5G')}, response={verify}"
            )

        if power_mode is not None and verify.get("PowerMode") != power_mode:
            raise HuaweiRouterError(
                f"PowerMode verification failed: requested={power_mode}, actual={verify.get('PowerMode')}, response={verify}"
            )
        if wlan_mode is not None and verify.get("WLANMode") != wlan_mode:
            raise HuaweiRouterError(
                f"WLANMode verification failed: requested={wlan_mode}, actual={verify.get('WLANMode')}, response={verify}"
            )

        return True

    def set_enable2g(self, enable: bool) -> bool:
        """
        Wrapper for set_radio_mode to avoid code duplication.
        """
        if not isinstance(enable, bool):
            raise TypeError("enable must be bool")
        return self.set_radio_mode(enable_2g=enable)

    def set_enable5g(self, enable: bool) -> bool:
        """
        Wrapper for set_radio_mode to avoid code duplication.
        """
        if not isinstance(enable, bool):
            raise TypeError("enable must be bool")
        return self.set_radio_mode(enable_5g=enable)

    # ----------------------------
    # MAC filter (model + conversions)
    # ----------------------------

    def get_wlan_filter_enhance(self) -> WlanFilterEnhance:
        obj = self._get_json("/api/ntwk/wlanfilterenhance")
        if isinstance(obj, dict):
            return obj
        if isinstance(obj, list) and all(isinstance(x, dict) for x in obj):
            return obj
        raise HuaweiRouterError(f"Unexpected /api/ntwk/wlanfilterenhance response: {obj!r}")

    @staticmethod
    def _extract_band_lists(
        band_obj: Dict[str, Any]
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str, str, bool, int]:
        """
        Return (blacklist, whitelist, id, freq, enabled, policy) from either key style.
        Accepts both:
          - BMACAddresses / WMACAddresses (list schema)
          - BMacFilters / WMacFilters (dict schema)
        """
        bid = str(band_obj.get("ID", "") or "")
        freq = str(band_obj.get("FrequencyBand", "") or "")
        enabled = bool(band_obj.get("MACAddressControlEnabled", True))
        policy = int(band_obj.get("MacFilterPolicy", 0) or 0)

        if "BMACAddresses" in band_obj or "WMACAddresses" in band_obj:
            b = band_obj.get("BMACAddresses")
            w = band_obj.get("WMACAddresses")
        else:
            b = band_obj.get("BMacFilters")
            w = band_obj.get("WMacFilters")

        if not isinstance(b, list):
            b = band_obj.get("BMACAddresses")
        if not isinstance(w, list):
            w = band_obj.get("WMACAddresses")
        if not isinstance(b, list):
            b = band_obj.get("BMacFilters")
        if not isinstance(w, list):
            w = band_obj.get("WMacFilters")

        b_list = [x for x in (b if isinstance(b, list) else []) if isinstance(x, dict)]
        w_list = [x for x in (w if isinstance(w, list) else []) if isinstance(x, dict)]
        return b_list, w_list, bid, freq, enabled, policy

    def _macfilter_from_raw(self, raw: WlanFilterEnhance) -> MacFilterConfig:
        """
        Convert GET schema (list or dict) into the internal dataclass model.
        """
        def default_band(key: str) -> BandConfig:
            if key == "config2g":
                return BandConfig(
                    ID="InternetGatewayDevice.X_Config.Wifi.Radio.1.Ssid.1.",
                    FrequencyBand="2.4GHz",
                    MACAddressControlEnabled=True,
                    MacFilterPolicy=0,
                )
            return BandConfig(
                ID="InternetGatewayDevice.X_Config.Wifi.Radio.2.Ssid.1.",
                FrequencyBand="5GHz",
                MACAddressControlEnabled=True,
                MacFilterPolicy=0,
            )

        def band_from_obj(key: str, obj: Dict[str, Any]) -> BandConfig:
            b_raw, w_raw, bid, freq, enabled, policy = self._extract_band_lists(obj)
            band = default_band(key)
            band.ID = bid or band.ID
            band.FrequencyBand = freq or band.FrequencyBand
            band.MACAddressControlEnabled = bool(enabled)
            band.MacFilterPolicy = int(policy)

            b_entries = [MacEntry.from_dict(x) for x in b_raw]
            w_entries = [MacEntry.from_dict(x) for x in w_raw]
            band.BMacFilters = [e for e in b_entries if e is not None]
            band.WMacFilters = [e for e in w_entries if e is not None]
            return band

        if isinstance(raw, dict):
            c2 = raw.get("config2g")
            c5 = raw.get("config5g")
            b2 = band_from_obj("config2g", c2) if isinstance(c2, dict) else default_band("config2g")
            b5 = band_from_obj("config5g", c5) if isinstance(c5, dict) else default_band("config5g")
            return MacFilterConfig(config2g=b2, config5g=b5)

        # list schema
        assert isinstance(raw, list)
        by_freq: Dict[str, Dict[str, Any]] = {}
        for band in raw:
            if not isinstance(band, dict):
                continue
            freq = str(band.get("FrequencyBand", "") or "")
            if freq:
                by_freq[freq] = band

        b2 = band_from_obj("config2g", by_freq.get("2.4GHz", {}))
        b5 = band_from_obj("config5g", by_freq.get("5GHz", {}))
        return MacFilterConfig(config2g=b2, config5g=b5)

    # Public MAC filter methods

    def list_mac_filters(self) -> List[Dict[str, Any]]:
        """
        Returns a stable list for CLI rendering (same format as before):
        [
          {band,id,enabled,policy,blacklist:[{HostName,MACAddress}],whitelist:[...]}
        ]
        """
        raw = self.get_wlan_filter_enhance()
        cfg = self._macfilter_from_raw(raw)

        def band_payload(b: BandConfig) -> Dict[str, Any]:
            # ensure stable output
            bl = sorted([e.to_dict() for e in b.BMacFilters], key=lambda x: (x.get("HostName", ""), x.get("MACAddress", "")))
            wl = sorted([e.to_dict() for e in b.WMacFilters], key=lambda x: (x.get("HostName", ""), x.get("MACAddress", "")))
            return {
                "band": b.FrequencyBand,
                "id": b.ID,
                "enabled": bool(b.MACAddressControlEnabled),
                "policy": b.MacFilterPolicy,
                "blacklist": bl,
                "whitelist": wl,
            }

        return [band_payload(cfg.config2g), band_payload(cfg.config5g)]

    def clear_mac_filters(self, *, which: str = "both") -> bool:
        which = which.lower().strip()
        if which not in ("black", "white", "both"):
            raise ValueError("which must be one of: black, white, both")

        cfg = self._macfilter_from_raw(self.get_wlan_filter_enhance())

        for key, band in (("config2g", cfg.config2g), ("config5g", cfg.config5g)):
            if which in ("black", "both"):
                band.BMacFilters = []
            if which in ("white", "both"):
                band.WMacFilters = []
            band.MACAddressControlEnabled = True
            band.MacFilterPolicy = int(band.MacFilterPolicy or 0)
            band.ensure_required(key)

        self._post_json("/api/ntwk/wlanfilterenhance", cfg.to_gui_payload())
        return True

    def set_mac_filter(
        self,
        *,
        blacklist: bool,
        hostname: str,
        mac_address: str,
        preserve_existing: bool = True,
        remove: bool = False,
    ) -> bool:
        """
        Add/update/remove an entry in MAC filter lists (both 2.4G and 5G).

        - blacklist=True: operate on BMacFilters (denylist)
          blacklist=False: operate on WMacFilters (allowlist)

        - remove=True: remove the MAC from the selected list; ignores hostname/preserve_existing.

        - preserve_existing=True: upsert within existing list
          preserve_existing=False: replace lists (selected list becomes only this entry; the other list cleared)
        """
        cfg = self._macfilter_from_raw(self.get_wlan_filter_enhance())

        mac_n = _normalize_mac(mac_address)
        entry = MacEntry(HostName=hostname, MACAddress=mac_n)

        for key, band in (("config2g", cfg.config2g), ("config5g", cfg.config5g)):
            if remove:
                band.remove(blacklist=blacklist, mac=mac_n)
            else:
                if preserve_existing:
                    band.upsert(blacklist=blacklist, entry=entry)
                else:
                    band.replace_with_single(blacklist=blacklist, entry=entry)

            band.MACAddressControlEnabled = True
            band.MacFilterPolicy = int(band.MacFilterPolicy or 0)
            band.ensure_required(key)

        self._post_json("/api/ntwk/wlanfilterenhance", cfg.to_gui_payload())
        return True

    # ----------------------------
    # SSID
    # ----------------------------
    def get_router_settings(self, *, type_: str = "notshowpassall") -> Dict[str, Any]:
        """
        Get SSID settings (raw JSON).

        Endpoint observed in HAR:
          GET /api/ntwk/WlanGuideBasic?type=notshowpassall
        """
        obj = self._get_json(f"/api/ntwk/WlanGuideBasic?type={type_}")
        if not isinstance(obj, dict):
            raise HuaweiRouterError(f"Unexpected /api/ntwk/WlanGuideBasic response: {obj!r}")
        return obj

    def set_ssid(
        self,
        *,
        ssid: str,
        channel_2g: Optional[int] = None,
        channel_5g: Optional[int] = None,
        enable: bool = True,
        advertisement: int = 1,
        wmm: bool = True,
        dbho_enable: Optional[bool] = None,
        sync_wifi_pwd: int = 0,
        username: str = "admin",
    ) -> bool:
        """
        Set SSID for both 2.4G and 5G bands.

        Safest approach: reads current settings first and preserves existing
        WiFi password by NOT including wpakey in the request.

        Args:
            ssid: New SSID name for both bands
            channel_2g: Channel for 2.4GHz (default: keep current)
            channel_5g: Channel for 5GHz (default: keep current)
            enable: Enable/disable the SSID
            advertisement: SSID advertisement setting
            wmm: WMM (WiFi Multimedia) enable
            dbho_enable: Dual-band handover enable (default: keep current)
            sync_wifi_pwd: Sync WiFi password flag (0=no sync, 1=sync)
            username: Admin username

        Returns:
            True on success

        Raises:
            HuaweiRouterError: If the API request fails
        """
        # First, read current settings to preserve existing channel settings
        current = self.get_router_settings(type_="notshowpassall")

        # Extract current WifiConfig to get existing channel settings
        wifi_config = current.get("WifiConfig", [])
        config2g_current = {}
        config5g_current = {}
        for cfg in wifi_config:
            if cfg.get("FrequencyBand") == "2.4GHz":
                config2g_current = cfg
            elif cfg.get("FrequencyBand") == "5GHz":
                config5g_current = cfg

        # Also preserve DbhoEnable if not explicitly set
        if dbho_enable is None:
            dbho_enable = current.get("DbhoEnable", True)

        # Build config2g - use current channel if not specified (DO NOT include wpakey)
        config2g_data = {
            "ID": "InternetGatewayDevice.X_Config.Wifi.Radio.1.Ssid.1.",
            "ssid": ssid,
            "ssidenable": enable,
            "beacontype": "11i",
            "wpaencmode": "AES",
            "notsetwebpassword": True,
            "channel": int(channel_2g) if channel_2g is not None else int(config2g_current.get("Channel", 6) or 6),
            "wmm": bool(wmm),
            "advertisement": int(advertisement),
        }

        # Build config5g - use current channel if not specified (DO NOT include wpakey)
        config5g_data = {
            "ID": "InternetGatewayDevice.X_Config.Wifi.Radio.2.Ssid.1.",
            "ssid": ssid,
            "ssidenable": enable,
            "beacontype": "11i",
            "wpaencmode": "AES",
            "channel": int(channel_5g) if channel_5g is not None else int(config5g_current.get("Channel", 36) or 36),
            "wmm": bool(wmm),
            "advertisement": int(advertisement),
        }

        # Build the full payload matching the browser capture format:
        # {"data": {...}, "action": "...", "csrf": {...}}
        # We use _request directly to avoid double-wrapping by _post_json
        payload = {
            "data": {
                "config2g": config2g_data,
                "config5g": config5g_data,
                "setGuestSsid": False,
                "DbhoEnable": bool(dbho_enable),
                "SyncWifiPwd": int(sync_wifi_pwd),
                "oldPwd": "",
                "username": username,
                "wifiCompatEnable": False,
            },
            "action": "SsidSettings",
            "csrf": {"csrf_param": self._csrf.param, "csrf_token": self._csrf.token},
        }

        self._request(
            "POST",
            "/api/ntwk/WlanGuideBasic?type=notshowpassall",
            json_body=payload,
            expect_json=True,
            check_error=True,
        )
        return True

    # ----------------------------
    # Dual-band / DBHO (mesh steering / band steering)
    # ----------------------------

    def get_dbho(self) -> Dict[str, Any]:
        """
        Read dual-band/DBHO state.

        Endpoint observed in HAR:
          GET /api/ntwk/wlandbho
        """
        obj = self._get_json("/api/ntwk/wlandbho")
        if not isinstance(obj, dict):
            raise HuaweiRouterError(f"Unexpected /api/ntwk/wlandbho response: {obj!r}")
        return obj

    def set_dbho(self, enable: bool) -> bool:
        """
        Enable/disable dual-band/DBHO.

        Endpoint observed in HAR:
          POST /api/ntwk/wlandbho
          data: {"DbhoEnable": <bool>}
        """
        if not isinstance(enable, bool):
            raise TypeError("enable must be bool")
        self._post_json("/api/ntwk/wlandbho", {"DbhoEnable": enable})
        return True

    # ----------------------------
    # WiFi sync wait (mesh)
    # ----------------------------

    def get_wifi_sync_status(self) -> Dict[str, Any]:
        """
        GET /api/ntwk/wlanwifisync
        Expected: {"WifisyncStatus": true/false}
        """
        obj = self._get_json("/api/ntwk/wlanwifisync")
        if not isinstance(obj, dict):
            raise HuaweiRouterError(f"Unexpected /api/ntwk/wlanwifisync response: {obj!r}")
        return obj

    def wait_wifi_sync(
        self,
        *,
        timeout: float = 120.0,
        interval: float = 2.0,
    ) -> bool:
        """
        Poll /api/ntwk/wlanwifisync until WifisyncStatus becomes True or timeout expires.

        Returns:
          True  -> synced
          False -> timed out
        """
        if timeout <= 0:
            raise ValueError("timeout must be > 0")
        if interval <= 0:
            raise ValueError("interval must be > 0")

        import time

        deadline = time.monotonic() + float(timeout)
        last_obj: Optional[Dict[str, Any]] = None

        while True:
            last_obj = self.get_wifi_sync_status()
            v = last_obj.get("WifisyncStatus", None)
            if isinstance(v, bool) and v is True:
                return True

            if time.monotonic() >= deadline:
                return False

            time.sleep(float(interval))