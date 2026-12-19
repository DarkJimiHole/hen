#!/usr/bin/env python3
"""
hen: change a dynamic IP from Telegram and keep relay forwarding in sync.

One file, three roles (HEN_ROLE in /etc/hen/hen.env):
  bot    runs on the wg.sh server (C): Telegram bot, 30s patrol, Cloudflare DDNS,
         pushes new IPs to relays
  node   runs on the dynamic-IP machine (A): changes and queries the IP through the
         provider's local API
  relay  runs on the easynftables relay (B): points forwarding rules at a new IP with `nf`

Agents (node, relay) listen only on their WireGuard address and answer only the
wg.sh server's tunnel IP: WireGuard binds that address to the server's key, so it is
the authentication. Only the Python standard library is used.
"""

from __future__ import annotations

import html
import ipaddress
import json
import logging
import os
import random
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

VERSION = "0.1.3"
DEFAULT_PORT = 18731
ENV_FILE = Path(os.environ.get("HEN_ENV_FILE", "/etc/hen/hen.env"))

# Provider presets for the node agent. The API is reached from the node itself.
PROVIDERS: dict[str, dict[str, Any]] = {
    "HighEndNetwork": {
        "base": "http://100.100.101.101:8002",
        "get_path": "/getip",
        "change_path": "/changeip",
        # /changeip blocks about 33s while the IP is being changed
        "change_timeout": 120,
    },
}

IPV4_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
SERVICE_NAME_RE = re.compile(r"^[A-Za-z0-9@._:-]+$")
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$")


# =============================================================== common


def load_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return values
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        values[key.strip()] = value
    return values


_FILE_ENV = load_env_file(ENV_FILE)


def conf(key: str, default: str = "") -> str:
    return os.environ.get(key, _FILE_ENV.get(key, default)).strip()


def conf_int(key: str, default: int, minimum: int = 1) -> int:
    try:
        return max(minimum, int(conf(key, str(default))))
    except ValueError:
        return default


def valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ValueError:
        return False


def public_ipv4(value: str) -> bool:
    try:
        return ipaddress.IPv4Address(value).is_global
    except ValueError:
        return False


class HttpError(Exception):
    pass


def http_request(method: str, url: str, body: dict[str, Any] | None = None, timeout: float = 10) -> tuple[int, bytes]:
    data = json.dumps(body, ensure_ascii=False).encode("utf-8") if body is not None else None
    headers = {"User-Agent": f"hen/{VERSION}", "Accept": "application/json"}
    if data is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()
    except (urllib.error.URLError, OSError) as exc:
        reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
        raise HttpError(f"连接失败：{reason}") from exc


def http_json(method: str, url: str, body: dict[str, Any] | None = None, timeout: float = 10) -> dict[str, Any]:
    """Call a hen agent. Agents always answer {"ok": bool, ...}."""
    status, raw = http_request(method, url, body, timeout)
    try:
        data = json.loads(raw.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        snippet = raw[:120].decode("utf-8", errors="replace")
        raise HttpError(f"HTTP {status}，返回的不是 JSON：{snippet}") from exc
    if not isinstance(data, dict):
        raise HttpError(f"HTTP {status}，返回格式不对")
    if status >= 400 or not data.get("ok"):
        raise HttpError(str(data.get("error") or f"HTTP {status}"))
    return data


def setup_logging() -> None:
    logging.basicConfig(
        level=getattr(logging, conf("LOG_LEVEL", "INFO").upper(), logging.INFO),
        format="%(levelname)s %(message)s",
        stream=sys.stdout,
    )


# =============================================================== agent HTTP server

Route = Callable[[dict[str, Any]], tuple[int, dict[str, Any]]]


class AgentHandler(BaseHTTPRequestHandler):
    server: "AgentServer"
    server_version = f"hen/{VERSION}"

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def _dispatch(self, method: str) -> None:
        client = self.client_address[0]
        if client != self.server.hub:
            logging.warning("rejected request from %s", client)
            self._reply(403, {"ok": False, "error": "forbidden"})
            return
        path = urllib.parse.urlsplit(self.path).path
        route = self.server.routes.get((method, path))
        if route is None:
            self._reply(404, {"ok": False, "error": "not found"})
            return
        body: dict[str, Any] = {}
        if method == "POST":
            try:
                length = int(self.headers.get("Content-Length") or 0)
                if length > 65536:
                    raise ValueError("body too large")
                parsed = json.loads(self.rfile.read(length) or b"{}")
                if not isinstance(parsed, dict):
                    raise ValueError("body must be a JSON object")
                body = parsed
            except (ValueError, json.JSONDecodeError) as exc:
                self._reply(400, {"ok": False, "error": f"bad request: {exc}"})
                return
        try:
            status, payload = route(body)
        except Exception as exc:  # noqa: BLE001
            logging.exception("handler %s %s failed", method, path)
            status, payload = 500, {"ok": False, "error": str(exc)}
        self._reply(status, payload)

    def _reply(self, status: int, payload: dict[str, Any]) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class AgentServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, listen: str, port: int, hub: str, routes: dict[tuple[str, str], Route]):
        self.hub = hub
        self.routes = routes
        super().__init__((listen, port), AgentHandler)


def serve_agent(role: str, routes: dict[tuple[str, str], Route]) -> int:
    listen = conf("HEN_LISTEN")
    hub = conf("HEN_HUB")
    port = conf_int("HEN_PORT", DEFAULT_PORT)
    if not valid_ipv4(listen) or not valid_ipv4(hub):
        logging.error("HEN_LISTEN and HEN_HUB must be IPv4 addresses (got %r, %r)", listen, hub)
        return 1
    try:
        server = AgentServer(listen, port, hub, routes)
    except OSError as exc:
        # usually the wg interface is not up yet; systemd restarts us
        logging.error("cannot listen on %s:%s: %s", listen, port, exc)
        return 1
    logging.info("hen %s %s agent listening on %s:%s, hub %s", VERSION, role, listen, port, hub)
    server.serve_forever()
    return 0


# =============================================================== node agent (A)


class NodeAgent:
    def __init__(self) -> None:
        self.name = conf("HEN_NAME") or socket.gethostname()
        self.provider = conf("HEN_PROVIDER", "HighEndNetwork")
        preset = PROVIDERS.get(self.provider)
        if preset is None:
            raise SystemExit(f"unknown provider {self.provider!r}; known: {', '.join(PROVIDERS)}")
        base = conf("HEN_PROVIDER_BASE", preset["base"]).rstrip("/")
        self.get_url = base + preset["get_path"]
        self.change_url = base + preset["change_path"]
        self.change_timeout = conf_int("HEN_CHANGE_TIMEOUT", preset["change_timeout"])
        self.confirm_seconds = conf_int("HEN_CONFIRM_SECONDS", 60)
        self.poll_interval = float(conf("HEN_IP_POLL_INTERVAL", "2") or 2)
        self.hub = conf("HEN_HUB")
        self.port = conf_int("HEN_PORT", DEFAULT_PORT)
        self.iface = conf("HEN_IFACE")
        self.watch_seconds = conf_int("HEN_WATCH_SECONDS", 10, minimum=3)
        self.tunnel_wait = conf_int("HEN_TUNNEL_WAIT_SECONDS", 15, minimum=3)  # per attempt
        self.tunnel_deadline = conf_int("HEN_TUNNEL_DEADLINE_SECONDS", 180, minimum=10)  # all attempts
        self.last_ip = ""  # last public IP seen by the watcher or a change job
        # services whose long-lived connections stay on the old IP (e.g. komari-agent)
        self.restart_services = [
            name for name in conf("HEN_RESTART_SERVICES").replace(",", " ").split() if SERVICE_NAME_RE.match(name)
        ]
        self.last_after: dict[str, Any] = {}  # result of the last after_ip_change
        self.lock = threading.Lock()
        self.job: dict[str, Any] = {
            "job": 0, "state": "idle", "old_ip": "", "new_ip": "",
            "error": "", "detail": "", "restarted": [], "started_at": 0, "finished_at": 0,
        }

    def routes(self) -> dict[tuple[str, str], Route]:
        return {
            ("GET", "/info"): self.h_info,
            ("GET", "/ip"): self.h_ip,
            ("GET", "/change"): self.h_change_status,
            ("POST", "/change"): self.h_change,
        }

    def get_ip(self, timeout: float = 8) -> str:
        status, raw = http_request("GET", self.get_url, timeout=timeout)
        text = raw.decode("utf-8", errors="replace").strip()
        ip = ""
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                ip = str(data.get("ip") or "").strip()
        except json.JSONDecodeError:
            match = IPV4_RE.search(text)
            ip = match.group(0) if match else ""
        if status >= 400 or not valid_ipv4(ip):
            raise HttpError(f"服务商查询接口返回异常：HTTP {status} {text[:120]}")
        return ip

    def h_info(self, _body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return 200, {"ok": True, "role": "node", "name": self.name, "provider": self.provider, "version": VERSION}

    def h_ip(self, _body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        try:
            return 200, {"ok": True, "ip": self.get_ip(), "after_change": self.last_after}
        except HttpError as exc:
            return 502, {"ok": False, "error": str(exc)}

    def h_change_status(self, _body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        with self.lock:
            return 200, {"ok": True, **self.job}

    def h_change(self, _body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        with self.lock:
            if self.job["state"] == "running":
                return 200, {"ok": True, **self.job}
            self.job = {
                "job": self.job["job"] + 1, "state": "running", "old_ip": "", "new_ip": "",
                "error": "", "detail": "", "restarted": [], "started_at": int(time.time()), "finished_at": 0,
            }
            job_id = self.job["job"]
            snapshot = dict(self.job)
        threading.Thread(target=self._run_change, args=(job_id,), daemon=True).start()
        return 202, {"ok": True, **snapshot}

    def _update_job(self, job_id: int, **fields: Any) -> None:
        with self.lock:
            if self.job["job"] == job_id:
                self.job.update(fields)

    def _run_change(self, job_id: int) -> None:
        try:
            old_ip = self.get_ip()
        except HttpError:
            old_ip = ""
        self._update_job(job_id, old_ip=old_ip)
        logging.info("change job %s started, old ip %s", job_id, old_ip or "-")

        accepted: bool | None = None  # None = no usable answer (timeout, connection error)
        try:
            status, raw = http_request("GET", self.change_url, timeout=self.change_timeout)
            text = raw.decode("utf-8", errors="replace").strip()
            detail = f"HTTP {status} {text[:200]}"
            try:
                data = json.loads(text)
            except json.JSONDecodeError:
                data = None
            accepted = isinstance(data, dict) and str(data.get("status", "")).lower() == "success"
        except HttpError as exc:
            detail = f"请求服务商接口失败：{exc}"
        logging.info("change job %s: provider answered: %s", job_id, detail)

        # The answer has no IP in it: read the new IP from the query endpoint.
        wait = self.confirm_seconds if accepted else (15 if accepted is False else 90)
        deadline = time.time() + wait
        new_ip = ""
        while time.time() < deadline:
            try:
                ip = self.get_ip(timeout=5)
                if (old_ip and ip != old_ip) or (not old_ip and accepted):
                    new_ip = ip
                    break
            except HttpError:
                pass
            time.sleep(self.poll_interval)

        if new_ip:
            # refresh the tunnel before reporting success: the bot can only read the result through it
            with self.lock:
                self.last_ip = new_ip
            restarted = self.after_ip_change(f"change job {job_id}", new_ip)
            self._update_job(job_id, state="success", new_ip=new_ip, detail=detail, restarted=restarted,
                             finished_at=int(time.time()))
            logging.info("change job %s done: %s -> %s", job_id, old_ip or "-", new_ip)
            return
        if accepted:
            error = f"服务商接口返回成功，但 {wait} 秒内 IP 没有变化"
        elif accepted is False:
            error = "服务商接口没有返回 success"
        else:
            error = "请求服务商接口失败，IP 也没有变化"
        self._update_job(job_id, state="failed", error=error, detail=detail, finished_at=int(time.time()))
        logging.warning("change job %s failed: %s (%s)", job_id, error, detail)

    def watch_loop(self) -> None:
        """Notice IP changes made by the provider itself and refresh the tunnel,
        otherwise the bot can no longer reach this node to find out."""
        while True:
            time.sleep(self.watch_seconds)
            with self.lock:
                if self.job["state"] == "running":
                    continue  # the change job handles its own refresh
                last = self.last_ip
            try:
                ip = self.get_ip(timeout=5)
            except HttpError:
                continue
            with self.lock:
                if self.job["state"] == "running" or self.last_ip != last:
                    continue
                self.last_ip = ip
            if last and ip != last:
                logging.info("public ip changed outside a change job: %s -> %s", last, ip)
                self.after_ip_change("ip change detected", ip)

    def after_ip_change(self, reason: str, ip: str) -> list[str]:
        """Restore the wg tunnel first (so the bot can reach us again), then restart the
        configured services. Returns one line per service for the Telegram message."""
        self.restore_tunnel(reason)
        results = []
        for name in self.restart_services:
            try:
                proc = subprocess.run(["systemctl", "restart", name], capture_output=True, text=True, timeout=60)
            except (OSError, subprocess.TimeoutExpired) as exc:
                results.append(f"{name} 重启失败：{exc}")
                logging.warning("%s: restart %s failed: %s", reason, name, exc)
                continue
            if proc.returncode == 0:
                results.append(f"{name} 已重启")
                logging.info("%s: restarted %s", reason, name)
            else:
                error = (proc.stderr.strip().splitlines() or [f"exit {proc.returncode}"])[-1]
                results.append(f"{name} 重启失败：{error}")
                logging.warning("%s: restart %s failed: %s", reason, name, error)
        with self.lock:
            self.last_after = {"ip": ip, "results": results, "at": int(time.time())}
        return results

    def wg_rx(self) -> int | None:
        """Bytes received from the hub over wg (None if unknown)."""
        try:
            proc = subprocess.run(["wg", "show", self.iface, "transfer"], capture_output=True, text=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            return None
        if proc.returncode != 0:
            return None
        total = 0
        for line in proc.stdout.splitlines():
            parts = line.split()
            if len(parts) >= 3 and parts[1].isdigit():
                total += int(parts[1])
        return total

    def restore_tunnel(self, reason: str) -> bool:
        """After the public IP changes, the provider's NAT keeps mapping the existing wg
        UDP flow to the old, dead IP. `/getip` reports the new IP a few seconds before
        traffic really flows, so one port move can happen too early and land on the old
        IP again. Move the port and wait for the hub to answer (it always does within
        10s: WireGuard's passive keepalive); retry with a fresh port until it answers."""
        if not self.iface:
            logging.warning("HEN_IFACE is not set; cannot refresh the wg tunnel")
            self.nudge_hub()
            return False
        deadline = time.time() + self.tunnel_deadline
        attempt = 0
        while time.time() < deadline:
            attempt += 1
            before = self.wg_rx()
            self.refresh_tunnel(f"{reason} (attempt {attempt})")
            if before is None:
                return False  # cannot verify; one refresh is all we can do
            wait_until = min(deadline, time.time() + self.tunnel_wait)
            while time.time() < wait_until:
                time.sleep(1)
                now_rx = self.wg_rx()
                if now_rx is not None and now_rx > before:
                    logging.info("%s: tunnel to hub is back after %d attempt(s)", reason, attempt)
                    return True
        logging.warning("%s: hub did not answer within %ss", reason, self.tunnel_deadline)
        return False

    def refresh_tunnel(self, reason: str) -> None:
        """Move wg to a new local UDP port (a new flow gets a fresh NAT mapping) and nudge the hub."""
        if self.iface:
            for _ in range(5):
                port = random.randint(20000, 60000)
                try:
                    proc = subprocess.run(["wg", "set", self.iface, "listen-port", str(port)],
                                          capture_output=True, text=True, timeout=10)
                except (OSError, subprocess.TimeoutExpired) as exc:
                    logging.warning("wg set %s listen-port failed: %s", self.iface, exc)
                    break
                if proc.returncode == 0:
                    logging.info("%s: moved wg %s to udp port %s", reason, self.iface, port)
                    break
                logging.warning("wg set %s listen-port %s failed: %s", self.iface, port, proc.stderr.strip())
        self.nudge_hub()

    def nudge_hub(self) -> None:
        """Send a few packets over wg so the server learns our new endpoint at once
        instead of waiting for the next keepalive (up to 25s)."""
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
                for _ in range(3):
                    sock.sendto(b"hen", (self.hub, self.port))
                    time.sleep(0.3)
        except OSError:
            pass


# =============================================================== relay agent (B)


def find_nf() -> str:
    configured = conf("HEN_NF")
    if configured:
        return configured
    for candidate in ("/usr/local/sbin/nf", "/usr/local/bin/nf"):
        if Path(candidate).is_file():
            return candidate
    return ""


def read_forward_rules(path: Path) -> list[dict[str, str]]:
    """easynftables rules: id|in_port|dest_target|dest_port|remark|dest_ip"""
    rules = []
    for line in path.read_text(encoding="utf-8").splitlines():
        parts = line.split("|")
        if len(parts) < 5 or not parts[0].strip():
            continue
        rid, in_port, target, dest_port, remark = (p.strip() for p in parts[:5])
        dest_ip = parts[5].strip() if len(parts) > 5 else ""
        ip = dest_ip or (target if valid_ipv4(target) else "")
        rules.append({
            "id": rid, "in_port": in_port, "target": target,
            "dest_port": dest_port, "remark": remark, "ip": ip,
        })
    return rules


class RelayAgent:
    def __init__(self) -> None:
        self.name = conf("HEN_NAME") or socket.gethostname()
        self.rules_file = Path(conf("HEN_RULES_FILE", "/etc/nft-forward/forwards.db"))
        self.lock = threading.Lock()

    def routes(self) -> dict[tuple[str, str], Route]:
        return {
            ("GET", "/info"): self.h_info,
            ("GET", "/rules"): self.h_rules,
            ("POST", "/update"): self.h_update,
        }

    def h_info(self, _body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        return 200, {"ok": True, "role": "relay", "name": self.name, "version": VERSION, "nf": bool(find_nf())}

    def h_rules(self, _body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        try:
            return 200, {"ok": True, "rules": read_forward_rules(self.rules_file)}
        except OSError as exc:
            return 500, {"ok": False, "error": f"读取 {self.rules_file} 失败：{exc}"}

    def h_update(self, body: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        remark = str(body.get("remark") or "").strip()
        ip = str(body.get("ip") or "").strip()
        if not remark:
            return 400, {"ok": False, "error": "备注不能为空"}
        if not public_ipv4(ip):
            return 400, {"ok": False, "error": f"{ip or '空'} 不是公网 IPv4"}
        with self.lock:
            try:
                rules = read_forward_rules(self.rules_file)
            except OSError as exc:
                return 500, {"ok": False, "error": f"读取 {self.rules_file} 失败：{exc}"}
            matched = [r for r in rules if r["remark"] == remark]
            if not matched:
                return 404, {"ok": False, "error": f"中转机上没有备注为 {remark} 的转发规则"}
            old_ips = sorted({r["ip"] for r in matched if r["ip"]})
            if all(r["ip"] == ip for r in matched):
                return 200, {"ok": True, "changed": False, "count": len(matched), "old_ips": old_ips}
            nf = find_nf()
            if not nf:
                return 500, {"ok": False, "error": "找不到 easynftables 的 nf 命令"}
            try:
                proc = subprocess.run(
                    ["bash", nf, "--set-dest-ip-by-remark", remark, ip],
                    capture_output=True, text=True, timeout=120,
                )
            except subprocess.TimeoutExpired:
                return 500, {"ok": False, "error": "nf 执行超时"}
            output = ANSI_RE.sub("", (proc.stdout + proc.stderr)).strip()[-500:]
            if proc.returncode != 0:
                logging.warning("nf failed for remark=%s ip=%s: %s", remark, ip, output)
                return 500, {"ok": False, "error": f"nf 执行失败：{output}"}
            logging.info("updated remark=%s %s -> %s (%d rules)", remark, ",".join(old_ips) or "-", ip, len(matched))
            return 200, {"ok": True, "changed": True, "count": len(matched), "old_ips": old_ips}


# =============================================================== bot (C): Telegram


class TelegramError(Exception):
    pass


class Telegram:
    def __init__(self, token: str, api_base: str) -> None:
        self.base = f"{api_base.rstrip('/')}/bot{token}/"

    def call(self, method: str, params: dict[str, Any], timeout: float = 20) -> Any:
        data = json.dumps(params, ensure_ascii=False).encode("utf-8")
        request = urllib.request.Request(
            self.base + method, data=data, headers={"Content-Type": "application/json"}, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
        except (urllib.error.URLError, OSError) as exc:
            reason = exc.reason if isinstance(exc, urllib.error.URLError) else exc
            raise TelegramError(f"network: {reason}") from exc
        try:
            payload = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise TelegramError("non-JSON response") from exc
        if not payload.get("ok"):
            raise TelegramError(str(payload.get("description") or payload))
        return payload.get("result")

    def send(self, chat_id: int, text: str, markup: dict[str, Any] | None = None) -> Any:
        params: dict[str, Any] = {
            "chat_id": chat_id, "text": text, "parse_mode": "HTML", "disable_web_page_preview": True,
        }
        if markup:
            params["reply_markup"] = markup
        return self.call("sendMessage", params)

    def edit(self, chat_id: int, message_id: int | None, text: str, markup: dict[str, Any] | None = None) -> None:
        if message_id is None:
            self.send(chat_id, text, markup)
            return
        params: dict[str, Any] = {
            "chat_id": chat_id, "message_id": message_id, "text": text,
            "parse_mode": "HTML", "disable_web_page_preview": True,
        }
        if markup:
            params["reply_markup"] = markup
        try:
            self.call("editMessageText", params)
        except TelegramError as exc:
            error = str(exc).lower()
            if "message is not modified" in error:
                return
            if "can't be edited" in error or "not found" in error or "no text" in error:
                self.send(chat_id, text, markup)
                return
            raise

    def answer(self, callback_id: str, text: str = "") -> None:
        try:
            self.call("answerCallbackQuery", {"callback_query_id": callback_id, "text": text})
        except TelegramError as exc:
            logging.debug("answerCallbackQuery failed: %s", exc)


# Same look as ippanelbot: IPs and domains in <code>, purity link, bold titles.
AUTO_CODE_RE = re.compile(
    r"(?<![\w/])((?:\d{1,3}\.){3}\d{1,3}|(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,})(?![\w/.])"
)
PURITY_RE = re.compile(r"www\.iplark\.com/((?:\d{1,3}\.){3}\d{1,3})")


def purity_line(ip: str) -> str:
    return f"IP 纯净度：www.iplark.com/{ip}"


def render(text: str) -> str:
    """Plain text -> Telegram HTML. The first line and numbered lines are bold."""
    parts: list[str] = []
    last = 0
    for match in AUTO_CODE_RE.finditer(text):
        parts.append(html.escape(text[last:match.start()], quote=False))
        parts.append(f"<code>{html.escape(match.group(1), quote=False)}</code>")
        last = match.end()
    parts.append(html.escape(text[last:], quote=False))
    out = PURITY_RE.sub(lambda m: f'<a href="https://{m.group(0)}">{m.group(0)}</a>', "".join(parts))
    lines = out.split("\n")
    for index, line in enumerate(lines):
        plain = re.sub(r"<[^>]+>", "", line)
        if plain.strip() and not line[:1].isspace() and (index == 0 or re.match(r"^\d+\.\s", plain)):
            lines[index] = f"<b>{line}</b>"
    return "\n".join(lines)


def cb(action: str, a: Any = "", b: Any = "") -> str:
    return "|".join([action, urllib.parse.quote(str(a), safe=""), urllib.parse.quote(str(b), safe="")])


def parse_cb(data: str) -> tuple[str, str, str]:
    parts = data.split("|", 2)
    while len(parts) < 3:
        parts.append("")
    return parts[0], urllib.parse.unquote(parts[1]), urllib.parse.unquote(parts[2])


def button(text: str, data: str) -> dict[str, str]:
    return {"text": text[:60], "callback_data": data}


def fmt_time(ts: float) -> str:
    return time.strftime("%m-%d %H:%M:%S", time.localtime(ts)) if ts else "-"


# =============================================================== bot (C): Cloudflare


class Cloudflare:
    def __init__(self, token: str, zone_id: str, ttl: int) -> None:
        self.token = token
        self.zone_id = zone_id
        self.ttl = 1 if ttl == 1 else max(60, min(86400, ttl))
        self.base = f"https://api.cloudflare.com/client/v4/zones/{urllib.parse.quote(zone_id)}/dns_records"

    def _request(self, method: str, url: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode("utf-8") if body is not None else None
        request = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self.token}", "Content-Type": "application/json",
        })
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
        except (urllib.error.URLError, OSError) as exc:
            raise HttpError(f"Cloudflare 网络错误：{getattr(exc, 'reason', exc)}") from exc
        try:
            payload = json.loads(raw.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            raise HttpError("Cloudflare 返回的不是 JSON") from exc
        if not payload.get("success"):
            errors = payload.get("errors") or []
            messages = [str(e.get("message") or e) for e in errors if isinstance(e, dict)]
            raise HttpError("Cloudflare：" + ("; ".join(messages[:3]) or "请求失败"))
        return payload

    def upsert(self, hostname: str, ip: str, record_id: str = "") -> str:
        body = {"type": "A", "name": hostname, "content": ip, "ttl": self.ttl, "proxied": False}
        if record_id:
            try:
                self._request("PATCH", f"{self.base}/{urllib.parse.quote(record_id)}", body)
                return record_id
            except HttpError:
                pass  # deleted or changed in the dashboard: look it up again
        query = urllib.parse.urlencode({"type": "A", "name": hostname})
        found = self._request("GET", f"{self.base}?{query}").get("result") or []
        if found:
            record_id = str(found[0]["id"])
            self._request("PATCH", f"{self.base}/{urllib.parse.quote(record_id)}", body)
            return record_id
        return str(self._request("POST", self.base, body)["result"]["id"])


# =============================================================== bot (C): state


class Store:
    """Small JSON state file. Hold `lock` while reading or changing `data`."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.lock = threading.RLock()
        self.data: dict[str, Any] = {"nodes": {}, "relays": {}, "ddns": {}, "bindings": [], "next_binding_id": 1}
        if path.exists():
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                self.data.update(loaded)

    def save(self) -> None:
        with self.lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, ensure_ascii=False, indent=1), encoding="utf-8")
            os.replace(tmp, self.path)

    @property
    def nodes(self) -> dict[str, dict[str, Any]]:
        return self.data["nodes"]

    @property
    def relays(self) -> dict[str, dict[str, Any]]:
        return self.data["relays"]

    @property
    def ddns(self) -> dict[str, dict[str, Any]]:
        return self.data["ddns"]

    @property
    def bindings(self) -> list[dict[str, Any]]:
        return self.data["bindings"]


def addr_sort_key(addr: str) -> tuple[int, ...]:
    try:
        return tuple(int(p) for p in addr.split("."))
    except ValueError:
        return (999,)


# =============================================================== bot (C): app


class Bot:
    def __init__(self) -> None:
        token = conf("TELEGRAM_BOT_TOKEN")
        if not token:
            raise SystemExit("TELEGRAM_BOT_TOKEN is required")
        self.allowed = {int(x) for x in re.split(r"[\s,]+", conf("TELEGRAM_ALLOWED_CHAT_IDS")) if x.lstrip("-").isdigit()}
        if not self.allowed:
            raise SystemExit("TELEGRAM_ALLOWED_CHAT_IDS is required")
        self.net = conf("HEN_NET").rstrip(".")
        self.self_ip = conf("HEN_SELF_IP")
        if not re.fullmatch(r"\d{1,3}\.\d{1,3}\.\d{1,3}", self.net) or not valid_ipv4(self.self_ip):
            raise SystemExit("HEN_NET (like 10.66.66) and HEN_SELF_IP (like 10.66.66.1) are required")
        self.port = conf_int("HEN_PORT", DEFAULT_PORT)
        self.patrol_seconds = conf_int("HEN_PATROL_SECONDS", 30, minimum=10)
        self.scan_seconds = conf_int("HEN_SCAN_SECONDS", 600, minimum=60)
        self.change_wait = conf_int("HEN_CHANGE_WAIT_SECONDS", 240, minimum=60)
        self.tg = Telegram(token, conf("TELEGRAM_API_BASE", "https://api.telegram.org"))
        self.store = Store(Path(conf("HEN_STATE_FILE", "/var/lib/hen/state.json")))
        cf_token, cf_zone = conf("CLOUDFLARE_API_TOKEN"), conf("CLOUDFLARE_ZONE_ID")
        self.cf = Cloudflare(cf_token, cf_zone, conf_int("DDNS_TTL", 60)) if cf_token and cf_zone else None
        self.changing: set[str] = set()
        self.changing_lock = threading.Lock()
        self.sync_lock = threading.Lock()
        self.pending: dict[int, dict[str, Any]] = {}
        self.stop = threading.Event()

    # ------------------------------------------------ agent calls

    def agent(self, method: str, addr: str, path: str, body: dict[str, Any] | None = None, timeout: float = 10) -> dict[str, Any]:
        return http_json(method, f"http://{addr}:{self.port}{path}", body, timeout)

    def node_label(self, addr: str) -> str:
        node = self.store.nodes.get(addr) or {}
        return f"{node.get('name') or addr}（{node.get('provider') or '?'}）"

    def relay_label(self, addr: str) -> str:
        return (self.store.relays.get(addr) or {}).get("name") or addr

    def sorted_nodes(self) -> list[str]:
        with self.store.lock:
            return sorted(self.store.nodes, key=addr_sort_key)

    def sorted_relays(self) -> list[str]:
        with self.store.lock:
            return sorted(self.store.relays, key=addr_sort_key)

    # ------------------------------------------------ discovery

    def scan(self) -> tuple[list[str], list[str]]:
        addrs = [f"{self.net}.{i}" for i in range(1, 255) if f"{self.net}.{i}" != self.self_ip]

        def probe(addr: str) -> tuple[str, dict[str, Any] | None]:
            try:
                return addr, self.agent("GET", addr, "/info", timeout=3)
            except HttpError:
                return addr, None

        with ThreadPoolExecutor(max_workers=64) as pool:
            results = list(pool.map(probe, addrs))
        now = int(time.time())
        found_nodes, found_relays = [], []
        with self.store.lock:
            for addr, info in results:
                if not info:
                    continue
                role = info.get("role")
                if role == "node":
                    node = self.store.nodes.setdefault(addr, {"ip": ""})
                    node.update(name=str(info.get("name") or addr), provider=str(info.get("provider") or "?"),
                                online=True, last_seen=now)
                    found_nodes.append(addr)
                elif role == "relay":
                    relay = self.store.relays.setdefault(addr, {})
                    relay.update(name=str(info.get("name") or addr), online=True, last_seen=now)
                    found_relays.append(addr)
            for addr, node in self.store.nodes.items():
                if addr not in found_nodes:
                    node["online"] = False
            for addr, relay in self.store.relays.items():
                if addr not in found_relays:
                    relay["online"] = False
            self.store.save()
        logging.info("scan: nodes=%s relays=%s", found_nodes, found_relays)
        return found_nodes, found_relays

    # ------------------------------------------------ sync (DDNS + relay)

    def reconcile(self, addr: str, ip: str, force: bool = False) -> list[tuple[str, bool]]:
        """Bring the DDNS record and relay rules of one node to `ip`.
        Returns (line, notable) pairs; notable = the error state changed."""
        results: list[tuple[str, bool]] = []
        with self.sync_lock:
            with self.store.lock:
                ddns = dict(self.store.ddns.get(addr) or {})
                bindings = [dict(b) for b in self.store.bindings if b["node"] == addr]

            if ddns and self.cf and (force or ddns.get("last_ip") != ip or ddns.get("error")):
                prev = ddns.get("error", "")
                hostname = ddns["hostname"]
                try:
                    record_id = self.cf.upsert(hostname, ip, ddns.get("record_id", ""))
                    fields = {"record_id": record_id, "last_ip": ip, "last_sync": int(time.time()), "error": ""}
                    results.append((f"DDNS：{hostname} → {ip}", bool(prev)))
                except HttpError as exc:
                    fields = {"error": str(exc)}
                    results.append((f"DDNS 同步失败：{hostname}：{exc}", str(exc) != prev))
                with self.store.lock:
                    if addr in self.store.ddns:
                        self.store.ddns[addr].update(fields)
                        self.store.save()

            for binding in bindings:
                if not force and binding.get("last_ip") == ip and not binding.get("error"):
                    continue
                prev = binding.get("error", "")
                where = f"{self.relay_label(binding['relay'])}（备注 {binding['remark']}）"
                try:
                    data = self.agent("POST", binding["relay"], "/update", {"remark": binding["remark"], "ip": ip}, timeout=150)
                    state = f"已更新 {data.get('count', '?')} 条规则" if data.get("changed") else "已是最新"
                    fields = {"last_ip": ip, "last_sync": int(time.time()), "error": ""}
                    results.append((f"中转同步：{where} {state}", bool(prev)))
                except HttpError as exc:
                    fields = {"error": str(exc)}
                    results.append((f"中转同步失败：{where}：{exc}", str(exc) != prev))
                with self.store.lock:
                    for stored in self.store.bindings:
                        if stored["id"] == binding["id"]:
                            stored.update(fields)
                    self.store.save()
        return results

    # ------------------------------------------------ patrol

    def patrol_loop(self, last_scan: float = 0.0) -> None:
        while not self.stop.is_set():
            try:
                if time.time() - last_scan >= self.scan_seconds:
                    self.scan()
                    last_scan = time.time()
                self.patrol_once()
            except Exception:  # noqa: BLE001
                logging.exception("patrol failed")
            self.stop.wait(self.patrol_seconds)

    def is_changing(self, addr: str) -> bool:
        with self.changing_lock:
            return addr in self.changing

    def patrol_once(self) -> None:
        for addr in self.sorted_nodes():
            if self.is_changing(addr):
                continue
            try:
                answer = self.agent("GET", addr, "/ip", timeout=10)
                ip = answer["ip"]
            except (HttpError, KeyError) as exc:
                with self.store.lock:
                    if addr in self.store.nodes and self.store.nodes[addr].get("online", True):
                        logging.info("node %s unreachable: %s", addr, exc)
                        self.store.nodes[addr]["online"] = False
                        self.store.save()
                continue
            if not valid_ipv4(ip) or self.is_changing(addr):
                continue
            now = int(time.time())
            with self.store.lock:
                node = self.store.nodes.get(addr)
                if node is None:
                    continue
                old = node.get("ip", "")
                node.update(ip=ip, online=True, last_seen=now)
                if old and old != ip:
                    node["last_change_at"] = now
                self.store.save()
            results = self.reconcile(addr, ip)
            if old and old != ip:
                logging.info("node %s ip changed outside the bot: %s -> %s", addr, old, ip)
                lines = [f"{self.node_label(addr)} IP 已变化", "不是通过 Bot 更换的，已自动同步。",
                         f"变化前：{old}", f"变化后：{ip}", purity_line(ip)]
                after = answer.get("after_change") or {}
                if after.get("ip") == ip and after.get("results"):
                    lines.append("落地机：" + "，".join(after["results"]))
                if results:
                    lines.append("")
                    lines.extend(line for line, _ in results)
                self.notify("\n".join(lines))
            else:
                notable = [line for line, flag in results if flag]
                if notable:
                    self.notify("\n".join([f"{self.node_label(addr)} 同步状态变化", *notable]))

    def notify(self, text: str) -> None:
        for chat_id in sorted(self.allowed):
            try:
                self.tg.send(chat_id, render(text))
            except TelegramError as exc:
                logging.warning("notify %s failed: %s", chat_id, exc)

    # ------------------------------------------------ main loop

    def run(self) -> int:
        logging.info("hen %s bot starting, net %s.0/24, self %s", VERSION, self.net, self.self_ip)
        try:
            self.tg.call("setMyCommands", {"commands": [
                {"command": "start", "description": "打开主面板"},
                {"command": "ip", "description": "查询 IP"},
                {"command": "change", "description": "更换 IP"},
                {"command": "relay", "description": "中转绑定"},
                {"command": "ddns", "description": "DDNS 管理"},
                {"command": "scan", "description": "扫描机器"},
                {"command": "cancel", "description": "取消当前输入"},
                {"command": "help", "description": "帮助"},
            ]})
        except TelegramError as exc:
            logging.warning("setMyCommands failed: %s", exc)
        try:
            self.scan()  # before the startup panel, so it shows the machine counts
        except Exception:  # noqa: BLE001
            logging.exception("initial scan failed")
        threading.Thread(target=self.patrol_loop, args=(time.time(),), name="patrol", daemon=True).start()
        for chat_id in sorted(self.allowed):
            try:
                self.send_start_panel(chat_id)
            except TelegramError as exc:
                logging.warning("startup notice to %s failed: %s", chat_id, exc)

        offset = 0
        while not self.stop.is_set():
            try:
                updates = self.tg.call("getUpdates", {
                    "offset": offset, "timeout": 30, "allowed_updates": ["message", "callback_query"],
                }, timeout=45)
            except TelegramError as exc:
                logging.warning("getUpdates: %s", exc)
                time.sleep(3)
                continue
            for update in updates:
                offset = max(offset, int(update["update_id"]) + 1)
                try:
                    if "message" in update:
                        self.handle_message(update["message"])
                    elif "callback_query" in update:
                        self.handle_callback(update["callback_query"])
                except Exception:  # noqa: BLE001
                    logging.exception("update handler failed")
        return 0

    # ------------------------------------------------ dispatch

    def handle_message(self, message: dict[str, Any]) -> None:
        chat_id = int((message.get("chat") or {}).get("id"))
        text = (message.get("text") or "").strip()
        if chat_id not in self.allowed:
            self.tg.send(chat_id, "未授权。")
            return
        state = self.pending.get(chat_id)
        if state and state.get("mode") == "ddns_hostname" and text and not text.startswith("/"):
            self.handle_ddns_hostname(chat_id, text, state)
            return
        command = text.split(maxsplit=1)[0].split("@", 1)[0].lower() if text else ""
        if command == "/start":
            self.send_start_panel(chat_id)
        elif command == "/help":
            self.send_help(chat_id)
        elif command == "/ip":
            self.send_status(chat_id)
        elif command == "/change":
            self.send_change_menu(chat_id)
        elif command == "/relay":
            self.send_relay_menu(chat_id)
        elif command == "/relaydel":
            self.handle_relay_delete(chat_id, text)
        elif command == "/ddns":
            self.send_ddns_menu(chat_id)
        elif command == "/ddnsdel":
            self.handle_ddns_delete(chat_id, text)
        elif command == "/scan":
            self.run_scan(chat_id)
        elif command == "/cancel":
            self.pending.pop(chat_id, None)
            self.tg.send(chat_id, "已取消当前输入。")
        else:
            self.send_help(chat_id)

    def handle_callback(self, callback: dict[str, Any]) -> None:
        callback_id = str(callback.get("id"))
        message = callback.get("message") or {}
        chat_id = int((message.get("chat") or {}).get("id"))
        message_id = int(message.get("message_id"))
        if chat_id not in self.allowed:
            self.tg.answer(callback_id, "未授权")
            return
        action, a, b = parse_cb(str(callback.get("data") or ""))
        toast = {"confirm": "开始更换", "scan": "开始扫描", "relay_sync": "开始同步", "ddns_sync": "开始同步"}.get(action, "")
        self.tg.answer(callback_id, toast)

        if action == "cmd_ip":
            self.send_status(chat_id, message_id)
        elif action == "cmd_change":
            self.send_change_menu(chat_id, message_id)
        elif action == "cmd_relay":
            self.send_relay_menu(chat_id, message_id)
        elif action == "cmd_ddns":
            self.send_ddns_menu(chat_id, message_id)
        elif action == "cmd_help":
            self.send_help(chat_id)
        elif action == "scan":
            self.run_scan(chat_id, message_id)
        elif action == "pick":
            self.show_confirm(chat_id, message_id, a)
        elif action == "confirm":
            self.start_change(chat_id, message_id, a)
        elif action == "cancel":
            self.tg.edit(chat_id, message_id, "已取消更换。")
        elif action == "relay_add":
            self.send_node_picker(chat_id, message_id, "relay_node", "选择要绑定中转的落地机")
        elif action == "relay_node":
            self.send_relay_picker(chat_id, message_id, a)
        elif action == "relay_relay":
            self.send_rule_picker(chat_id, message_id, a, b)
        elif action == "relay_rule":
            self.bind_rule(chat_id, message_id, int(a or -1))
        elif action == "relay_list":
            self.send_relay_list(chat_id, message_id)
        elif action == "relay_sync":
            self.sync_all(chat_id, message_id, "中转同步")
        elif action == "ddns_add":
            self.send_node_picker(chat_id, message_id, "ddns_node", "选择要配置 DDNS 的落地机")
        elif action == "ddns_node":
            self.ask_ddns_hostname(chat_id, message_id, a)
        elif action == "ddns_list":
            self.send_ddns_list(chat_id, message_id)
        elif action == "ddns_sync":
            self.sync_all(chat_id, message_id, "DDNS 手动同步")

    # ------------------------------------------------ panels

    def main_keyboard(self) -> dict[str, Any]:
        return {"inline_keyboard": [
            [button("查询 IP", cb("cmd_ip")), button("更换 IP", cb("cmd_change"))],
            [button("中转绑定", cb("cmd_relay")), button("DDNS", cb("cmd_ddns"))],
            [button("扫描机器", cb("scan")), button("帮助", cb("cmd_help"))],
        ]}

    def send_start_panel(self, chat_id: int) -> None:
        with self.store.lock:
            nodes, relays = len(self.store.nodes), len(self.store.relays)
        text = "\n".join([
            "HEN 动态 IP 管理",
            f"落地机：{nodes} 台　中转机：{relays} 台",
            "请选择下方按钮操作。",
        ])
        self.tg.send(chat_id, render(text), self.main_keyboard())

    def send_help(self, chat_id: int) -> None:
        lines = [
            "可用操作",
            "/ip - 查询每台落地机当前公网 IP",
            "/change - 选择落地机更换 IP",
            "/relay - 中转绑定（落地机 IP 变化时自动更新中转机的转发）",
            "/relaydel 1 - 按绑定列表序号删除中转绑定",
            "/ddns - Cloudflare DDNS",
            "/ddnsdel 1 - 按绑定列表序号删除 DDNS 绑定",
            "/scan - 扫描 wg 内网里的落地机和中转机",
            "/cancel - 取消当前输入",
            "",
            f"Bot 每 {self.patrol_seconds} 秒检查一次落地机 IP，服务商自己换了 IP 也会自动同步。",
        ]
        self.tg.send(chat_id, render("\n".join(lines)), self.main_keyboard())

    def no_nodes_text(self) -> str:
        return "还没有发现落地机。\n请在落地机上安装 hen 落地 agent，然后点「扫描机器」。"

    def run_scan(self, chat_id: int, message_id: int | None = None) -> None:
        def work() -> None:
            nodes, relays = self.scan()
            lines = ["扫描完成", f"网段：{self.net}.0/24", ""]
            lines.append(f"落地机：{len(nodes)} 台")
            lines.extend(f"   {self.node_label(a)}　{a}" for a in nodes)
            lines.append(f"中转机：{len(relays)} 台")
            lines.extend(f"   {self.relay_label(a)}　{a}" for a in relays)
            with self.store.lock:
                offline = [a for a, n in self.store.nodes.items() if a not in nodes]
                offline += [a for a, r in self.store.relays.items() if a not in relays]
            if offline:
                lines += ["", "以下机器这次没有响应（保留记录）：", *(f"   {a}" for a in offline)]
            self.tg.edit(chat_id, msg_id, render("\n".join(lines)), self.main_keyboard())

        msg_id = message_id
        if msg_id is None:
            sent = self.tg.send(chat_id, "正在扫描 wg 内网…")
            msg_id = int(sent["message_id"])
        else:
            self.tg.edit(chat_id, msg_id, "正在扫描 wg 内网…")
        threading.Thread(target=self._guard, args=(work,), daemon=True).start()

    @staticmethod
    def _guard(fn: Callable[[], None]) -> None:
        try:
            fn()
        except Exception:  # noqa: BLE001
            logging.exception("background task failed")

    def live_ips(self, addrs: list[str]) -> dict[str, str | None]:
        def query(addr: str) -> tuple[str, str | None]:
            try:
                return addr, self.agent("GET", addr, "/ip", timeout=8)["ip"]
            except (HttpError, KeyError):
                return addr, None

        if not addrs:
            return {}
        with ThreadPoolExecutor(max_workers=min(16, len(addrs))) as pool:
            return dict(pool.map(query, addrs))

    def node_extra_lines(self, addr: str) -> list[str]:
        lines = []
        with self.store.lock:
            ddns = self.store.ddns.get(addr)
            bindings = [b for b in self.store.bindings if b["node"] == addr]
        if ddns:
            lines.append(f"   DDNS：{ddns['hostname']}" + ("（同步失败）" if ddns.get("error") else ""))
        for binding in bindings:
            flag = "（同步失败）" if binding.get("error") else ""
            lines.append(f"   中转：{self.relay_label(binding['relay'])} / 备注 {binding['remark']}{flag}")
        return lines

    def send_status(self, chat_id: int, message_id: int | None = None) -> None:
        addrs = self.sorted_nodes()
        if not addrs:
            self.tg.edit(chat_id, message_id, render(self.no_nodes_text()), self.main_keyboard())
            return
        live = self.live_ips(addrs)
        lines = ["当前 IP 状态", ""]
        for index, addr in enumerate(addrs, start=1):
            with self.store.lock:
                node = dict(self.store.nodes.get(addr) or {})
            lines.append(f"{index}. {self.node_label(addr)}")
            lines.append(f"   隧道地址：{addr}")
            if live.get(addr):
                lines.append(f"   当前公网 IP：{live[addr]}")
                lines.append("   状态：在线")
            else:
                lines.append(f"   上次公网 IP：{node.get('ip') or '未知'}")
                lines.append("   状态：离线（查询失败）")
            lines.extend(self.node_extra_lines(addr))
            lines.append("")
        keyboard = {"inline_keyboard": [[button("更换 IP", cb("cmd_change")), button("刷新", cb("cmd_ip"))]]}
        self.tg.edit(chat_id, message_id, render("\n".join(lines).strip()), keyboard)

    # ------------------------------------------------ change IP

    def send_change_menu(self, chat_id: int, message_id: int | None = None) -> None:
        addrs = self.sorted_nodes()
        if not addrs:
            self.tg.edit(chat_id, message_id, render(self.no_nodes_text()), self.main_keyboard())
            return
        rows = []
        lines = ["选择要更换 IP 的机器", ""]
        for index, addr in enumerate(addrs, start=1):
            with self.store.lock:
                node = dict(self.store.nodes.get(addr) or {})
            lines.append(f"{index}. {self.node_label(addr)}")
            lines.append(f"   当前公网 IP：{node.get('ip') or '未知'}")
            lines.append("")
            rows.append([button(f"{index}. 换 {node.get('name') or addr} {node.get('ip') or ''}", cb("pick", addr))])
        self.tg.edit(chat_id, message_id, render("\n".join(lines).strip()), {"inline_keyboard": rows})

    def show_confirm(self, chat_id: int, message_id: int, addr: str) -> None:
        if addr not in self.store.nodes:
            self.tg.edit(chat_id, message_id, "没有找到这台机器，请重新发送 /change。")
            return
        ip = self.live_ips([addr]).get(addr)
        lines = ["确认更换这台机器的 IP？", "", f"1. {self.node_label(addr)}",
                 f"   当前公网 IP：{ip or '查询失败'}"]
        lines.extend(self.node_extra_lines(addr))
        keyboard = {"inline_keyboard": [[button("确认更换", cb("confirm", addr)), button("取消", cb("cancel", addr))]]}
        self.tg.edit(chat_id, message_id, render("\n".join(lines)), keyboard)

    def start_change(self, chat_id: int, message_id: int, addr: str) -> None:
        with self.changing_lock:
            if addr in self.changing:
                self.tg.send(chat_id, "这台机器已经在更换中，请稍等。")
                return
            self.changing.add(addr)
        threading.Thread(target=self._guard, args=(lambda: self.perform_change(chat_id, message_id, addr),),
                         daemon=True).start()

    def perform_change(self, chat_id: int, message_id: int, addr: str) -> None:
        label = self.node_label(addr)
        started = time.time()
        try:
            with self.store.lock:
                before = (self.store.nodes.get(addr) or {}).get("ip", "")
            try:
                job = self.agent("POST", addr, "/change", timeout=15)
            except HttpError as exc:
                self.tg.edit(chat_id, message_id, render(f"{label} 更换失败：{exc}"))
                return
            job_id = job.get("job")
            last_text = ""
            result: dict[str, Any] | None = None
            while time.time() - started < self.change_wait:
                waited = int(time.time() - started)
                text = "\n".join([
                    f"正在更换 {label} 的 IP…",
                    f"换 IP 前：{before or '未知'}",
                    f"已等待 {waited} 秒（服务商接口约需 30~40 秒，期间落地机会短暂断网）",
                ])
                if text != last_text:
                    try:
                        self.tg.edit(chat_id, message_id, render(text))
                    except TelegramError as exc:
                        logging.debug("progress edit failed: %s", exc)
                    last_text = text
                time.sleep(5)
                try:
                    status = self.agent("GET", addr, "/change", timeout=8)
                except HttpError:
                    continue  # the node is offline while its IP changes
                if status.get("job") == job_id and status.get("state") in ("success", "failed"):
                    result = status
                    break

            if result is None:
                # The node never reported back in time. Did the IP change anyway?
                ip = self.live_ips([addr]).get(addr)
                if ip and before and ip != before:
                    result = {"state": "success", "old_ip": before, "new_ip": ip}
                else:
                    self.tg.edit(chat_id, message_id, render("\n".join([
                        f"{label} 换 IP 暂时无法确认",
                        f"换 IP 前：{before or '未知'}",
                        f"现在查询：{ip or '查询失败'}",
                        f"等了 {self.change_wait} 秒没有结果，Bot 不会重复提交，请稍后使用 /ip 查询。",
                    ])))
                    return

            if result.get("state") != "success":
                lines = [f"{label} 更换失败：{result.get('error') or '未知错误'}"]
                if result.get("detail"):
                    lines.append(f"接口返回：{result['detail']}")
                self.tg.edit(chat_id, message_id, render("\n".join(lines)))
                return

            old_ip = result.get("old_ip") or before
            new_ip = str(result.get("new_ip") or "")
            with self.store.lock:
                node = self.store.nodes.get(addr)
                if node is not None:
                    node.update(ip=new_ip, online=True, last_seen=int(time.time()), last_change_at=int(time.time()))
                    self.store.save()
            lines = [
                f"{label} 换 IP 已完成",
                f"换 IP 前：{old_ip or '未知'}",
                f"换 IP 后：{new_ip}",
                f"耗时：{int(time.time() - started)} 秒",
                purity_line(new_ip),
            ]
            if result.get("restarted"):
                lines.append("落地机：" + "，".join(result["restarted"]))
            results = self.reconcile(addr, new_ip)
            if results:
                lines.append("")
                lines.extend(line for line, _ in results)
            self.tg.edit(chat_id, message_id, render("\n".join(lines)))
        finally:
            with self.changing_lock:
                self.changing.discard(addr)

    # ------------------------------------------------ pickers shared by relay / DDNS

    def send_node_picker(self, chat_id: int, message_id: int, action: str, title: str) -> None:
        addrs = self.sorted_nodes()
        if not addrs:
            self.tg.edit(chat_id, message_id, render(self.no_nodes_text()), self.main_keyboard())
            return
        rows = []
        for index, addr in enumerate(addrs, start=1):
            with self.store.lock:
                ip = (self.store.nodes.get(addr) or {}).get("ip", "")
            rows.append([button(f"{index}. {self.node_label(addr)} {ip}", cb(action, addr))])
        back = "cmd_relay" if action.startswith("relay") else "cmd_ddns"
        rows.append([button("返回", cb(back))])
        self.tg.edit(chat_id, message_id, render(title), {"inline_keyboard": rows})

    # ------------------------------------------------ relay bindings

    def send_relay_menu(self, chat_id: int, message_id: int | None = None) -> None:
        with self.store.lock:
            count = len(self.store.bindings)
            relays = len(self.store.relays)
        text = "\n".join([
            "中转绑定",
            f"中转机：{relays} 台　已绑定：{count} 条",
            "",
            "落地机 IP 变化后，Bot 会把中转机上指定备注的转发规则改成新 IP。",
            "删除绑定：/relaydel 1",
        ])
        keyboard = {"inline_keyboard": [
            [button("添加绑定", cb("relay_add")), button("绑定列表", cb("relay_list"))],
            [button("立即同步", cb("relay_sync")), button("扫描机器", cb("scan"))],
        ]}
        self.tg.edit(chat_id, message_id, render(text), keyboard)

    def send_relay_picker(self, chat_id: int, message_id: int, node: str) -> None:
        relays = self.sorted_relays()
        if not relays:
            self.tg.edit(chat_id, message_id, render(
                "还没有发现中转机。\n请在中转机上安装 hen 中转 agent，然后点「扫描机器」。"), self.main_keyboard())
            return
        if len(relays) == 1:
            self.send_rule_picker(chat_id, message_id, node, relays[0])
            return
        rows = [[button(f"{i}. {self.relay_label(r)} {r}", cb("relay_relay", node, r))] for i, r in enumerate(relays, 1)]
        rows.append([button("返回", cb("cmd_relay"))])
        self.tg.edit(chat_id, message_id, render(f"选择中转机\n落地机：{self.node_label(node)}"), {"inline_keyboard": rows})

    def send_rule_picker(self, chat_id: int, message_id: int, node: str, relay: str) -> None:
        try:
            rules = self.agent("GET", relay, "/rules", timeout=10)["rules"]
        except (HttpError, KeyError) as exc:
            self.tg.edit(chat_id, message_id, render(f"读取 {self.relay_label(relay)} 的转发规则失败：{exc}"))
            return
        with self.store.lock:
            node_ip = (self.store.nodes.get(node) or {}).get("ip", "")
        remarks: list[str] = []
        lines = [f"选择要绑定的备注", f"落地机：{self.node_label(node)}　当前 IP：{node_ip or '未知'}",
                 f"中转机：{self.relay_label(relay)}", ""]
        for rule in rules:
            mark = "　← 正指向这台落地机" if node_ip and rule["ip"] == node_ip else ""
            remark = rule["remark"] or "（无备注，不能绑定）"
            lines.append(f"规则 {rule['id']}：端口 {rule['in_port']} → {rule['ip'] or rule['target']}:{rule['dest_port']}")
            lines.append(f"   备注：{remark}{mark}")
            if rule["remark"] and rule["remark"] not in remarks:
                remarks.append(rule["remark"])
        if not rules:
            lines.append("中转机上还没有转发规则。")
        lines += ["", "绑定按备注匹配：同一备注的所有规则都会一起更新。"]
        self.pending[chat_id] = {"mode": "relay_rule", "node": node, "relay": relay, "remarks": remarks}
        rows = []
        for index, remark in enumerate(remarks):
            count = sum(1 for r in rules if r["remark"] == remark)
            rows.append([button(f"绑定备注 {remark}（{count} 条规则）", cb("relay_rule", index))])
        rows.append([button("返回", cb("cmd_relay"))])
        self.tg.edit(chat_id, message_id, render("\n".join(lines)), {"inline_keyboard": rows})

    def bind_rule(self, chat_id: int, message_id: int, index: int) -> None:
        state = self.pending.pop(chat_id, None)
        if not state or state.get("mode") != "relay_rule" or not 0 <= index < len(state["remarks"]):
            self.tg.edit(chat_id, message_id, "选择已过期，请重新发送 /relay。")
            return
        node, relay, remark = state["node"], state["relay"], state["remarks"][index]
        with self.store.lock:
            for binding in self.store.bindings:
                if binding["relay"] == relay and binding["remark"] == remark:
                    owner = "这台落地机" if binding["node"] == node else self.node_label(binding["node"])
                    self.tg.edit(chat_id, message_id, render(f"备注 {remark} 已经绑定给{owner}，不能重复绑定。"))
                    return
            binding = {"id": self.store.data["next_binding_id"], "node": node, "relay": relay, "remark": remark,
                       "last_ip": "", "last_sync": 0, "error": ""}
            self.store.data["next_binding_id"] += 1
            self.store.bindings.append(binding)
            self.store.save()
            node_ip = (self.store.nodes.get(node) or {}).get("ip", "")
        lines = ["中转绑定已添加", f"落地机：{self.node_label(node)}", f"中转机：{self.relay_label(relay)}", f"备注：{remark}"]
        if node_ip:
            lines.append("")
            lines.extend(line for line, _ in self.reconcile(node, node_ip))
        else:
            lines.append("落地机 IP 还未知，下一次巡检时会自动同步。")
        self.tg.edit(chat_id, message_id, render("\n".join(lines)), self.main_keyboard())

    def send_relay_list(self, chat_id: int, message_id: int | None = None) -> None:
        with self.store.lock:
            bindings = [dict(b) for b in self.store.bindings]
        if not bindings:
            self.tg.edit(chat_id, message_id, "当前没有中转绑定。", {"inline_keyboard": [[button("添加绑定", cb("relay_add"))]]})
            return
        lines = ["中转绑定列表"]
        for index, b in enumerate(bindings, start=1):
            lines += ["", f"{index}. {self.node_label(b['node'])} → {self.relay_label(b['relay'])}",
                      f"   备注：{b['remark']}"]
            if b.get("last_ip"):
                lines.append(f"   上次同步：{b['last_ip']}（{fmt_time(b.get('last_sync', 0))}）")
            if b.get("error"):
                lines.append(f"   最近错误：{b['error']}")
            lines.append(f"   删除：/relaydel {index}")
        self.tg.edit(chat_id, message_id, render("\n".join(lines)))

    def handle_relay_delete(self, chat_id: int, text: str) -> None:
        parts = text.split()
        with self.store.lock:
            bindings = self.store.bindings
            if len(parts) != 2 or not parts[1].isdigit() or not 1 <= int(parts[1]) <= len(bindings):
                self.tg.send(chat_id, "用法：/relaydel 1（序号见 /relay 的绑定列表）")
                return
            removed = bindings.pop(int(parts[1]) - 1)
            self.store.save()
        self.tg.send(chat_id, render(f"已删除中转绑定：{self.node_label(removed['node'])} → "
                                     f"{self.relay_label(removed['relay'])}（备注 {removed['remark']}）\n"
                                     "中转机上的转发规则保持不变。"))

    def sync_all(self, chat_id: int, message_id: int, title: str) -> None:
        def work() -> None:
            lines = [f"{title}结果"]
            addrs = self.sorted_nodes()
            live = self.live_ips(addrs)
            for addr in addrs:
                ip = live.get(addr)
                if not ip:
                    lines.append(f"{self.node_label(addr)}：离线，跳过")
                    continue
                results = self.reconcile(addr, ip, force=True)
                if results:
                    lines.append("")
                    lines.append(f"{self.node_label(addr)}　{ip}")
                    lines.extend(f"   {line}" for line, _ in results)
            if len(lines) == 1:
                lines.append("没有需要同步的绑定。")
            self.tg.edit(chat_id, message_id, render("\n".join(lines)), self.main_keyboard())

        self.tg.edit(chat_id, message_id, "正在同步…")
        threading.Thread(target=self._guard, args=(work,), daemon=True).start()

    # ------------------------------------------------ DDNS

    def ddns_error(self) -> str:
        if self.cf is None:
            return "DDNS 未启用。请在 Bot 所在的机器上运行 sudo hen config 填写 Cloudflare API Token 和 Zone ID。"
        return ""

    def send_ddns_menu(self, chat_id: int, message_id: int | None = None) -> None:
        if error := self.ddns_error():
            self.tg.edit(chat_id, message_id, render(error))
            return
        with self.store.lock:
            count = len(self.store.ddns)
        text = "\n".join([
            "DDNS 管理", "Provider：Cloudflare", f"已绑定：{count} 台落地机", "",
            "添加绑定时只需要输入 hostname。", "删除绑定：/ddnsdel 1",
        ])
        keyboard = {"inline_keyboard": [
            [button("添加/修改绑定", cb("ddns_add")), button("绑定列表", cb("ddns_list"))],
            [button("手动同步", cb("ddns_sync")), button("帮助", cb("cmd_help"))],
        ]}
        self.tg.edit(chat_id, message_id, render(text), keyboard)

    def ask_ddns_hostname(self, chat_id: int, message_id: int, addr: str) -> None:
        if error := self.ddns_error():
            self.tg.edit(chat_id, message_id, render(error))
            return
        with self.store.lock:
            ip = (self.store.nodes.get(addr) or {}).get("ip", "")
            current = (self.store.ddns.get(addr) or {}).get("hostname", "")
        self.pending[chat_id] = {"mode": "ddns_hostname", "node": addr}
        lines = ["请输入这台落地机要绑定的 hostname。", f"目标：{self.node_label(addr)}", f"当前 IP：{ip or '未知'}"]
        if current:
            lines.append(f"当前绑定：{current}")
        lines += ["", "例如：hk1.example.com", "取消输入：/cancel"]
        self.tg.edit(chat_id, message_id, render("\n".join(lines)))

    def handle_ddns_hostname(self, chat_id: int, text: str, state: dict[str, Any]) -> None:
        hostname = text.strip().lower().rstrip(".")
        if not HOSTNAME_RE.match(hostname):
            self.tg.send(chat_id, render(f"{hostname} 不是有效的域名，请重新输入，或发送 /cancel 取消。"))
            return
        self.pending.pop(chat_id, None)
        addr = state["node"]
        with self.store.lock:
            old = self.store.ddns.get(addr) or {}
            keep_id = old.get("record_id", "") if old.get("hostname") == hostname else ""
            self.store.ddns[addr] = {"hostname": hostname, "record_id": keep_id, "last_ip": "", "last_sync": 0, "error": ""}
            self.store.save()
            ip = (self.store.nodes.get(addr) or {}).get("ip", "")
        lines = ["DDNS 绑定已保存", f"目标：{self.node_label(addr)}", f"域名：{hostname}"]
        if ip:
            lines.extend(line for line, _ in self.reconcile(addr, ip))
        else:
            lines.append("落地机 IP 还未知，下一次巡检时会自动同步。")
        self.tg.send(chat_id, render("\n".join(lines)), self.main_keyboard())

    def send_ddns_list(self, chat_id: int, message_id: int | None = None) -> None:
        with self.store.lock:
            items = sorted(self.store.ddns.items(), key=lambda kv: addr_sort_key(kv[0]))
        if not items:
            self.tg.edit(chat_id, message_id, "当前没有 DDNS 绑定。")
            return
        lines = ["DDNS 绑定列表"]
        for index, (addr, d) in enumerate(items, start=1):
            lines += ["", f"{index}. {self.node_label(addr)}", f"域名：{d['hostname']}"]
            if d.get("last_ip"):
                lines.append(f"上次同步：{d['last_ip']}（{fmt_time(d.get('last_sync', 0))}）")
            if d.get("error"):
                lines.append(f"最近错误：{d['error']}")
            lines.append(f"删除：/ddnsdel {index}")
        self.tg.edit(chat_id, message_id, render("\n".join(lines)))

    def handle_ddns_delete(self, chat_id: int, text: str) -> None:
        parts = text.split()
        with self.store.lock:
            keys = sorted(self.store.ddns, key=addr_sort_key)
            if len(parts) != 2 or not parts[1].isdigit() or not 1 <= int(parts[1]) <= len(keys):
                self.tg.send(chat_id, "用法：/ddnsdel 1（序号见 DDNS 绑定列表）")
                return
            addr = keys[int(parts[1]) - 1]
            removed = self.store.ddns.pop(addr)
            self.store.save()
        self.tg.send(chat_id, render(f"已删除 DDNS 绑定：{self.node_label(addr)} / {removed['hostname']}\n"
                                     "Cloudflare 上的 DNS 记录保持不变。"))


# =============================================================== CLI


def main(argv: list[str]) -> int:
    setup_logging()
    command = argv[1] if len(argv) > 1 else "run"
    if command == "run":
        command = conf("HEN_ROLE")
    if command == "version":
        print(VERSION)
        return 0
    if command == "providers":
        print("\n".join(PROVIDERS))
        return 0
    if command == "getip":  # used by the installer to check the node
        try:
            print(NodeAgent().get_ip())
            return 0
        except HttpError as exc:
            print(exc, file=sys.stderr)
            return 1
    if command == "rules":  # used by the installer to check the relay
        agent = RelayAgent()
        try:
            rules = read_forward_rules(agent.rules_file)
        except OSError as exc:
            print(exc, file=sys.stderr)
            return 1
        for rule in rules:
            print(f"{rule['id']}\t{rule['in_port']}\t{rule['ip'] or rule['target']}:{rule['dest_port']}\t{rule['remark']}")
        return 0
    if command == "node":
        node = NodeAgent()
        threading.Thread(target=node.watch_loop, name="watch", daemon=True).start()
        return serve_agent("node", node.routes())
    if command == "relay":
        return serve_agent("relay", RelayAgent().routes())
    if command == "bot":
        return Bot().run()
    print("usage: hen.py [run|bot|node|relay|getip|rules|providers|version]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
