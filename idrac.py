"""Read-only DIMM inventory and memory-related SEL entries from iDRAC7."""

import base64
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import http.client
import json
import re
import socket
import ssl
import time
from urllib.parse import quote, unquote, urlsplit
import uuid
from xml.etree import ElementTree
from xml.sax.saxutils import escape


HOST = "192.168.0.120"
CERT_SHA256 = "577461369dbdebc7daea9701ecdd03297bc74d4ce3eece23ee3feb63613ab031"
MEMORY = "/redfish/v1/Systems/System.Embedded.1/Memory"
SEL = "/redfish/v1/Managers/iDRAC.Embedded.1/Logs/Sel"
WS_ENUM = "http://schemas.xmlsoap.org/ws/2004/09/enumeration"
WS_MEMORY = "http://schemas.dell.com/wbem/wscim/1/cim-schema/2/DCIM_MemoryView"
MAX_JSON = 2 * 1024 * 1024
SLOT = re.compile(
    r"(?<![a-z0-9])(?:DIMM[\s_.:#/-]*(?:(?:SLOT|SOCKET)[\s_.:#/-]*)?)?"
    r"([AB])[\s_-]*(1[0-2]|[1-9])(?![a-z0-9])", re.I
)
MEMORY_EVENT = re.compile(r"\bDIMM|\bmemory\b|\bMEM\d{3,}\b|内存", re.I)


def timestamp():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def object_or_empty(value):
    return value if isinstance(value, dict) else {}


class DataError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


class Redfish:
    def __init__(self, host, username, password, fingerprint):
        self.host = host
        self.fingerprint = fingerprint.lower()
        self.authorization = "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode("ascii")
        # Scope certificate pinning to this client. Never send the header until
        # the TLS peer's exact certificate has been matched.
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        self.context.check_hostname = False
        self.context.verify_mode = ssl.CERT_NONE
        self.context.minimum_version = ssl.TLSVersion.TLSv1_2
        self.context.set_ciphers("ECDHE+AESGCM:AES256-GCM-SHA384:AES128-GCM-SHA256")

    def request(self, method, path, deadline, *, body=None, content_type=None):
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise DataError("unavailable", "本轮读取已达到时间上限。")
        conn = http.client.HTTPSConnection(self.host, timeout=min(7, remaining), context=self.context)
        connected = False
        try:
            conn.connect()
            connected = True
            peer = conn.sock.getpeercert(binary_form=True)
            if not peer or not hmac.compare_digest(hashlib.sha256(peer).hexdigest(), self.fingerprint):
                raise DataError("certificate", "iDRAC 证书与已核对的指纹不一致，本轮未发送登录凭据。")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise DataError("unavailable", "本轮读取已达到时间上限。")
            conn.sock.settimeout(min(17, remaining))
            headers = {"Accept": "application/json", "Authorization": self.authorization, "Connection": "close"}
            if content_type:
                headers.update({"Content-Type": content_type, "Accept": "application/soap+xml"})
            conn.request(method, path, body=body, headers=headers)
            with conn.getresponse() as response:
                if response.status == 401:
                    raise DataError("auth", "iDRAC 拒绝登录。核对账号和密码后重新启动实时看板。")
                if response.status == 403:
                    raise DataError("unavailable", "iDRAC 未授予此数据的读取权限。")
                if response.status != 200:
                    raise DataError("unavailable", f"iDRAC 接口返回 HTTP {response.status}。")
                result = response.read(MAX_JSON + 1)
            if len(result) > MAX_JSON:
                raise DataError("unavailable", "iDRAC 返回的内容超过读取上限。")
            return result
        except ssl.SSLError as exc:
            raise DataError("unavailable", "iDRAC 的 HTTPS 握手失败。") from exc
        except (socket.timeout, OSError) as exc:
            if connected:
                raise DataError("unavailable", "iDRAC 管理口可达，但读取硬件数据未完成。") from exc
            raise DataError("unreachable", "当前无法连接到 iDRAC 的 HTTPS 接口。") from exc
        except (ValueError, http.client.HTTPException) as exc:
            raise DataError("unavailable", "无法读取 iDRAC 返回的数据。") from exc
        finally:
            conn.close()

    def get(self, path, deadline):
        try:
            data = json.loads(self.request("GET", path, deadline))
        except ValueError as exc:
            raise DataError("unavailable", "无法读取 iDRAC 返回的数据。") from exc
        if not isinstance(data, dict):
            raise DataError("unavailable", "iDRAC 没有返回预期的数据格式。")
        return data

    def link(self, url, prefix):
        if not isinstance(url, str) or len(url) > 1024:
            return None
        # Some iDRAC7 links carry an unescaped #DIMMSlot... inside the ID.
        url = re.sub(r"#(?=DIMMSlot[AB]\d)", "%23", url, flags=re.I)
        try:
            target = urlsplit(url)
            if target.netloc and (target.scheme != "https" or target.hostname != self.host or target.port not in (None, 443) or target.username is not None):
                return None
        except ValueError:
            return None
        if (target.scheme and not target.netloc) or target.fragment:
            return None
        path = unquote(target.path)
        if ".." in path or not (path.rstrip("/") == prefix or path.startswith(prefix + "/")):
            return None
        return quote(path, safe="/.-_~:") + ("?" + quote(target.query, safe="$&=+%,;_-") if target.query else "")

    def memory_view(self, action, inner, deadline):
        # Enumerate/Pull read the existing inventory. They do not update it.
        envelope = f'''<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:n="{WS_ENUM}">
<s:Header><a:To s:mustUnderstand="true">https://{escape(self.host)}:443/wsman</a:To><w:ResourceURI s:mustUnderstand="true">{WS_MEMORY}</w:ResourceURI>
<a:ReplyTo><a:Address s:mustUnderstand="true">http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>
<a:Action s:mustUnderstand="true">{WS_ENUM}/{action}</a:Action><a:MessageID>uuid:{uuid.uuid4()}</a:MessageID>
<w:MaxEnvelopeSize s:mustUnderstand="true">153600</w:MaxEnvelopeSize><w:OperationTimeout>PT15S</w:OperationTimeout>
<w:SelectorSet><w:Selector Name="__cimnamespace">root/dcim</w:Selector></w:SelectorSet></s:Header><s:Body>{inner}</s:Body></s:Envelope>'''
        data = self.request("POST", "/wsman", deadline, body=envelope.encode(), content_type="application/soap+xml;charset=UTF-8")
        if re.search(br"<!\s*(?:DOCTYPE|ENTITY)\b", data, re.I):
            raise DataError("unavailable", "iDRAC 的硬件清单包含未预期的 XML 声明。")
        try:
            result = ElementTree.fromstring(data)
        except ElementTree.ParseError as exc:
            raise DataError("unavailable", "iDRAC 的硬件清单不是有效的 XML。") from exc
        if any(local_name(element.tag) == "Fault" for element in result.iter()):
            raise DataError("unavailable", "iDRAC 未能读取硬件清单。")
        return result


def slot_ids(*values):
    return list(dict.fromkeys(f"{bank.upper()}{number}" for value in values if isinstance(value, str)
                              for bank, number in SLOT.findall(unquote(value))))


def local_name(tag):
    return tag.rsplit("}", 1)[-1]


def positive_int(value, maximum):
    if isinstance(value, str) and len(value) <= 9 and value.isascii() and value.isdigit():
        number = int(value)
        if 0 < number <= maximum:
            return number
    return None


def classify_dell(record):
    choices = slot_ids(record.get("FQDD"), record.get("InstanceID"), record.get("DeviceDescription"))
    if len(choices) != 1:
        return None
    size = positive_int(record.get("Size"), 1024 * 1024)
    primary = record.get("PrimaryStatus")
    health = {"0": "Unknown", "1": "OK", "2": "Degraded", "3": "Error"}.get(primary)
    if primary == "3":
        kind, detail = "failed", "iDRAC 的硬件清单报告此槽位健康状态异常。"
    elif primary == "2":
        kind, detail = "warning", "iDRAC 的硬件清单报告此槽位健康状态下降。"
    elif primary == "1" and size:
        kind, detail = "online", "iDRAC 的硬件清单识别到内存，健康状态正常。"
    else:
        kind = "unknown"
        detail = ("iDRAC 的硬件清单识别到内存，但未确认它的健康或可用状态。" if size
                  else "iDRAC 的硬件清单没有提供足以判断此槽位的数据。")
    evidence = [f"硬件清单 PrimaryStatus：{health}（{primary}）"] if health else []
    speed = positive_int(record.get("CurrentOperatingSpeed"), 20000)
    if speed:
        evidence.append(f"清单记录的频率：{speed} MHz")
    inventory = record.get("LastSystemInventoryTime")
    inventory_at = None
    stamp = re.fullmatch(r"(20\d{12})(?:\.\d{6}([+-])(\d{3}))?", inventory) if isinstance(inventory, str) else None
    if stamp:
        try:
            at = datetime.strptime(stamp[1], "%Y%m%d%H%M%S")
            if stamp[2]:
                offset = int(stamp[2] + stamp[3])
                inventory_at = at.replace(tzinfo=timezone(timedelta(minutes=offset))).isoformat()
            else:
                evidence.append(f"上次硬件盘点：{at:%Y-%m-%d %H:%M:%S}（设备时间）")
        except ValueError:
            pass
    return choices[0], dict(kind=kind, detail=detail, capacityMiB=size, reportedPresent=bool(size),
                            inventoryAt=inventory_at, evidence=evidence)


def read_dell_inventory(client, deadline):
    rows = {}
    action = "Enumerate"
    payload = "<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>32</w:MaxElements></n:Enumerate>"
    for _ in range(3):
        result = client.memory_view(action, payload, deadline)
        for element in result.iter():
            if local_name(element.tag) != "DCIM_MemoryView":
                continue
            fields = {local_name(child.tag): child.text for child in element}
            parsed = classify_dell(fields)
            if parsed:
                slot, row = parsed
                if slot in rows and rows[slot] != row:
                    rows[slot] = {"kind": "unknown", "detail": "iDRAC 对同一槽位返回了相互冲突的读数。"}
                else:
                    rows[slot] = row
        context = next((node.text for node in result.iter() if local_name(node.tag) == "EnumerationContext"), None)
        if not context or len(context) > 1024 or any(local_name(node.tag) == "EndOfSequence" for node in result.iter()):
            return rows
        action = "Pull"
        payload = f"<n:Pull><n:EnumerationContext>{escape(context)}</n:EnumerationContext><n:MaxElements>32</n:MaxElements></n:Pull>"
    return rows


def classify(record, path=None):
    dell = object_or_empty(object_or_empty(record.get("Oem")).get("Dell"))
    dell_memory = object_or_empty(dell.get("DellMemory"))
    choices = slot_ids(record.get("DeviceLocator"), record.get("Name"), record.get("Id"),
                       record.get("@odata.id"), dell_memory.get("FQDD"), path)
    if len(choices) != 1:
        return None
    status = object_or_empty(record.get("Status"))
    state = status.get("State") if isinstance(status.get("State"), str) else ""
    raw_health = status.get("Health") or status.get("HealthRollup")
    health = raw_health if isinstance(raw_health, str) else ""
    size = record.get("CapacityMiB")
    if type(size) is not int or not (0 <= size <= 1024 * 1024):
        size = None
    match = state.casefold(), health.casefold()
    if match[0] in ("absent", "notpresent"):
        kind, detail = "absent", "iDRAC 明确报告此槽位未检测到内存。可能是空槽，也可能是预期的内存未被识别。"
    elif match[1] == "critical":
        kind, detail = "failed", "iDRAC 报告此槽位健康状态严重异常。需结合自检和交叉验证定位故障。"
    elif match[0] in ("disabled", "unavailableoffline", "standbyoffline"):
        kind, detail = "disabled", "iDRAC 报告此槽位已禁用或当前不可用。"
    elif match[1] == "warning" or match[0] == "degraded":
        kind, detail = "warning", "iDRAC 报告此槽位有健康告警。"
    elif match == ("enabled", "ok") and size != 0:
        kind, detail = "online", "iDRAC 报告内存已启用，健康状态正常。"
    else:
        kind, detail = "unknown", "iDRAC 返回了此槽位，但读数不完整或不能确定其状态。"
    evidence = [f"iDRAC {key}：{value[:40]}" for key, value in (("State", state), ("Health", health)) if value]
    return choices[0], {"kind": kind, "detail": detail, "capacityMiB": size,
                        "reportedPresent": kind != "absent" and (bool(size) or match[0] == "enabled"), "evidence": evidence}


def collection_pages(client, path, deadline, pages):
    root = path
    seen = set()
    for _ in range(pages):
        if not path or path in seen or time.monotonic() >= deadline:
            return
        seen.add(path)
        data = client.get(path, deadline)
        members = data.get("Members")
        if not isinstance(members, list):
            raise DataError("unavailable", "iDRAC 未返回可读的集合成员。")
        yield members
        path = client.link(data.get("Members@odata.nextLink") or data.get("@odata.nextLink"), root)


def read_inventory(client, deadline):
    rows, seen = {}, set()
    failed_members = 0
    for members in collection_pages(client, MEMORY, deadline, pages=2):
        for raw in members[:24]:
            if time.monotonic() >= deadline:
                return rows, failed_members + 1
            record = object_or_empty(raw)
            path = client.link(record.get("@odata.id"), MEMORY)
            if path in seen:
                continue
            if path:
                seen.add(path)
            if path and not object_or_empty(record.get("Status")):
                try:
                    record = client.get(path, deadline)
                except DataError as exc:
                    if exc.code in ("auth", "certificate"):
                        raise
                    failed_members += 1
                    continue
            parsed = classify(record, path)
            if parsed:
                slot, row = parsed
                if slot in rows and rows[slot] != row:
                    rows[slot] = {"kind": "unknown", "detail": "iDRAC 对同一槽位返回了相互冲突的读数。"}
                else:
                    rows[slot] = row
    return rows, failed_members


def read_events(client, deadline):
    events = []
    fetched = 0
    for members in collection_pages(client, SEL, deadline, pages=3):
        for raw in reversed(members[-128:]):
            entry = object_or_empty(raw)
            if "Message" not in entry and fetched < 8 and time.monotonic() < deadline:
                path = client.link(entry.get("@odata.id"), SEL)
                if path:
                    fetched += 1
                    try:
                        entry = client.get(path, deadline)
                    except DataError as exc:
                        if exc.code in ("auth", "certificate"):
                            raise
                        continue
            message = entry.get("Message")
            code = entry.get("MessageId")
            args = entry.get("MessageArgs")
            if not isinstance(message, str) or not MEMORY_EVENT.search(f"{code or ''} {message}"):
                continue
            locators = slot_ids(message, *(args if isinstance(args, list) else []))
            created = entry.get("Created")
            events.append({"slots": locators, "message": " ".join(message.split())[:320],
                           "at": created[:40] if isinstance(created, str) else None,
                           "code": code[:48] if isinstance(code, str) else None})
    return sorted(events, key=lambda event: event["at"] or "", reverse=True)[:12]


def sample(client):
    try:
        rows = read_dell_inventory(client, time.monotonic() + 21)
    except DataError as exc:
        if exc.code in ("auth", "certificate", "unreachable"):
            raise
        rows = {}
    failures, error = 0, None
    try:
        if not rows:
            rows, failures = read_inventory(client, time.monotonic() + 160)
    except DataError as exc:
        if exc.code in ("auth", "certificate", "unreachable"):
            raise
        rows, failures, error = {}, 0, exc
    try:
        events = read_events(client, time.monotonic() + 19)
    except DataError as exc:
        if exc.code in ("auth", "certificate"):
            raise
        events = []
    known = sum(row["kind"] != "unknown" for row in rows.values())
    if not rows and not events:
        raise error or DataError("unavailable", "iDRAC 没有返回可识别的槽位读数。")
    return rows, events, known, failures
