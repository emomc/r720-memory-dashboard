"""Serve the dashboard locally, with optional, explicitly started iDRAC polling."""

import argparse
from datetime import datetime, timedelta
import getpass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
from pathlib import Path
import re
import threading
from urllib.parse import urlsplit
import webbrowser

from idrac import CERT_SHA256, HOST, DataError, Redfish, sample, timestamp


DIST = Path(__file__).resolve().parent / "dist"
PRIVATE = tuple(ipaddress.ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"))
ASSETS = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/snapshot.js": ("snapshot.js", "text/javascript; charset=utf-8"),
}


def private_ipv4(value):
    try:
        ip = ipaddress.IPv4Address(value)
    except ipaddress.AddressValueError as exc:
        raise argparse.ArgumentTypeError("请输入内网 IPv4 地址。") from exc
    if not (ip.is_loopback or any(ip in net for net in PRIVATE)):
        raise argparse.ArgumentTypeError("只支持回环或内网 IPv4 地址。")
    return str(ip)


def load_snapshot():
    text = (DIST / "snapshot.js").read_text(encoding="utf-8").strip()
    prefix = "window.R720_SNAPSHOT = "
    if not text.startswith(prefix) or not text.endswith(";"):
        raise ValueError("snapshot format")
    return json.loads(text[len(prefix):-1])


class Monitor:
    def __init__(self, client=None, interval=40):
        self.client = client
        self.interval = interval
        self.snapshot = load_snapshot()
        self.last_live = None
        self.result = dict(self.snapshot, mode="snapshot", connection="waiting" if client else "offline",
                           checkedAt=None, events=[], message=("等待本轮 iDRAC 读取。先显示上次开机自检。" if client
                           else "当前显示上次开机自检。未读取的槽位显示为未知。"))
        self.stop = threading.Event()

    def refresh(self):
        try:
            rows, events, known, failures = sample(self.client)
            checked = timestamp()
            if not rows:
                self.result = dict(self.snapshot, mode="snapshot", connection="partial", checkedAt=checked,
                                   events=events, message="iDRAC 只返回了历史事件。槽位图仍显示上次开机自检。")
            else:
                mode = "live" if known == 24 and failures == 0 else "partial"
                present = sum(bool(row.get("reportedPresent")) for row in rows.values())
                inventory_dates = [datetime.fromisoformat(row["inventoryAt"]) for row in rows.values() if row.get("inventoryAt")]
                oldest = min(inventory_dates, default=None)
                inventory_old = bool(oldest and datetime.fromisoformat(checked) - oldest > timedelta(days=1))
                if inventory_old:
                    mode = "partial"
                current = dict(source="iDRAC 硬件清单", observedAt=checked, slots=rows, events=events,
                               inventoryAt=oldest.isoformat() if oldest else None, inventoryOld=inventory_old)
                self.last_live = current
                summary = f"清单识别到 {present} 条内存，确认 {known} / 24 个槽位的状态。"
                if inventory_old:
                    summary = f"iDRAC 保存的旧清单记录了 {present} 条内存。容量和健康标签来自清单，换槽后的状态需重新核对。"
                self.result = dict(current, mode=mode, connection=mode, checkedAt=checked, message=(
                    summary if mode == "live" or inventory_old else summary + "未确认的槽位显示为未知。"))
            return True
        except DataError as exc:
            fallback = self.last_live or self.snapshot
            message = "已显示上次读取的记录。" if self.last_live else "已显示上次开机自检。"
            self.result = dict(fallback, mode="snapshot", connection=exc.code, checkedAt=timestamp(),
                               message=f"{exc} {message}", events=fallback.get("events", []))
            # Don't repeatedly submit a rejected password or accept a different certificate.
            return exc.code not in ("auth", "certificate")

    def run(self):
        while not self.stop.is_set() and self.refresh():
            if self.stop.wait(self.interval):
                return


class Dashboard(ThreadingHTTPServer):
    allow_reuse_address = False
    daemon_threads = True

    def __init__(self, address, monitor):
        super().__init__(address, Handler)
        host, port = self.server_address
        self.host_headers = {f"{host}:{port}", host}
        if ipaddress.ip_address(host).is_loopback:
            self.host_headers.update({f"localhost:{port}", "localhost"})
        self.monitor = monitor
        self.assets = {route: ((DIST / filename).read_bytes(), kind) for route, (filename, kind) in ASSETS.items()}


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(8)
        super().setup()

    def log_message(self, *_args):
        pass

    def respond(self, status, body, content_type, include_body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        if include_body:
            try:
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

    def serve(self, include_body):
        if self.headers.get("Host", "").lower() not in self.server.host_headers or not self.path.startswith("/"):
            return self.respond(403, b"Forbidden", "text/plain", include_body)
        route = urlsplit(self.path).path
        if route == "/api/status":
            result = json.dumps(self.server.monitor.result, ensure_ascii=False, separators=(",", ":")).encode()
            return self.respond(200, result, "application/json; charset=utf-8", include_body)
        asset = self.server.assets.get(route)
        if asset:
            return self.respond(200, *asset, include_body)
        return self.respond(404, b"Not Found", "text/plain", include_body)

    def do_GET(self):
        self.serve(True)

    def do_HEAD(self):
        self.serve(False)


def main():
    parser = argparse.ArgumentParser(description="Dell PowerEdge R720 内存槽位看板")
    parser.add_argument("--live", action="store_true", help="启用只读 iDRAC 采集，启动时输入密码")
    parser.add_argument("--open", action="store_true", help="启动后打开本机浏览器")
    parser.add_argument("--listen", type=private_ipv4, default="127.0.0.1", help="看板所在电脑的内网地址；默认仅本机")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--idrac-host", type=private_ipv4, default=HOST)
    parser.add_argument("--username", default="root")
    parser.add_argument("--cert-sha256", default=CERT_SHA256)
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error("端口必须在 1024 至 65535 之间。")
    fingerprint = args.cert_sha256.replace(":", "").strip()
    if not re.fullmatch(r"[a-fA-F0-9]{64}", fingerprint):
        parser.error("证书 SHA-256 指纹须为 64 位十六进制字符。")
    if args.live and (not args.username or ":" in args.username):
        parser.error("请使用有效的 iDRAC 用户名。")
    client = None
    if args.live:
        password = getpass.getpass(f"iDRAC {args.idrac_host} ({args.username}) 密码: ")
        if not password:
            parser.error("未输入密码。")
        client = Redfish(args.idrac_host, args.username, password, fingerprint)
        del password
    monitor = Monitor(client)
    try:
        with Dashboard((args.listen, args.port), monitor) as server:
            if client:
                threading.Thread(target=monitor.run, name="idrac-reader", daemon=True).start()
            url = f"http://{args.listen}:{args.port}/"
            print(f"R720 内存看板: {url}", flush=True)
            print("关闭窗口或按 Ctrl+C 停止。", flush=True)
            if args.open:
                threading.Timer(0.2, lambda: webbrowser.open(url)).start()
            try:
                server.serve_forever(poll_interval=0.25)
            except KeyboardInterrupt:
                pass
    except OSError as exc:
        parser.exit(1, f"无法启动看板：{exc}\n")
    finally:
        monitor.stop.set()


if __name__ == "__main__":
    main()
