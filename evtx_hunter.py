#!/usr/bin/env python3
"""evtx-hunter: find attacker activity in Windows event logs, mapped to MITRE ATT&CK."""
import argparse
import base64
import binascii
import csv
import ipaddress
import json
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEVERITY = {"low": 0, "medium": 1, "high": 2, "critical": 3}
BAD_XML = re.compile("[\x00-\x08\x0b\x0c\x0e-\x1f\ufffe\uffff]|&#(?:x(?:0?[0-8bcef]|1[0-9a-f])|(?:[0-8]|1[124-9]|2[0-9]|3[01]));", re.I)

# Suspicious command lines. Some words use a [c]lass so antivirus does not flag this source file.
COMMANDS = [
    (r"\bvssadmin(\.exe)?\b.*\bdelete\b.*\bshadows\b|\bwmic\b.*\bshadowcopy\b.*\bdelete\b", "critical", "T1490", "Shadow copies deleted (common before ransomware)"),
    (r"\bcomsvcs(\.dll)?\b.*\bmini[d]ump\b|\bprocdump(64)?(\.exe)?\b.*\blsass\b", "critical", "T1003.001", "LSASS memory dump"),
    (r"\breg(\.exe)?\s+save\s+(hklm|hkey_local_machine)\\(sam|security|system)\b", "critical", "T1003.002", "Registry credential hive saved"),
    (r"\bwevtutil(\.exe)?\s+(cl|clear-log)\b|\bclear-eventlog\b", "high", "T1070.001", "Event log cleared from the command line"),
    (r"\bcertutil(\.exe)?\b.*(-|/)(urlcache|verifyctl)\b", "high", "T1105", "File download with certutil"),
    (r"\bbitsadmin(\.exe)?\b.*/transfer\b", "high", "T1197", "File download with BITS"),
    (r"\bmshta(\.exe)?\b.*(https?:|javascript:|vbscript:)", "high", "T1218.005", "Remote or inline script run with mshta"),
    (r"\brundll32(\.exe)?\b.*javascript:", "high", "T1218.011", "Script run with rundll32"),
    (r"\bregsvr32(\.exe)?\b.*/i:https?:", "high", "T1218.010", "Remote scriptlet run with regsvr32"),
    (r"\bset-mppreference\b.*-disable|\bnetsh\b.*\bfirewall\b.*\b(state\s+off|disable)\b", "high", "T1562", "Security tool disabled"),
    (r"\bnet1?(\.exe)?\s+(user\s+\S+\s+\S+.*/add|localgroup\s+\S+\s+\S+.*/add)", "medium", "T1136.001", "Account or group changed with net.exe"),
]
SCRIPT = [
    (r"am[s]iutils|am[s]iinitfailed", "critical", "T1562.001", "AMSI bypass attempt"),
    (r"invoke-mimi[k]atz|se[k]urlsa::", "critical", "T1003.001", "Credential theft tool"),
    (r"(downloadstring|downloadfile|downloaddata|invoke-webrequest|net\.webclient)[\s\S]*?(\biex\b|invoke-expression)"
     r"|(\biex\b|invoke-expression)[\s\S]*?(downloadstring|downloaddata|invoke-webrequest|net\.webclient)", "high", "T1059.001", "Download and execute in memory"),
    (r"frombase64string[\s\S]*?(\biex\b|invoke-expression|assembly\]?::load)", "high", "T1027", "Decode and execute"),
]
COMMANDS = [(re.compile(p, re.I | re.S), *rest) for p, *rest in COMMANDS]
SCRIPT = [(re.compile(p, re.I), *rest) for p, *rest in SCRIPT]
# PowerShell accepts any shortening of -EncodedCommand, and long dashes in place of the hyphen.
ENCODED = re.compile(r"\b(?:powershell|pwsh)(?:\.exe)?\b.*?\s[-/\u2013\u2014\u2015]e(?:c|n(?:c(?:o\w*)?)?)?\s+[\"']?([A-Za-z0-9+/=]{16,})", re.I | re.S)
SHADY_PATH = re.compile(r"powershell|pwsh|cmd(\.exe)?\s+/c|%comspec%|\\admin\$|\\temp\\|\\users\\public\\|\\programdata\\[^\\]+\.exe|rundll32|mshta", re.I)
LSASS_ACCESS = {0x1010, 0x1410, 0x1438, 0x143A, 0x1F0FFF, 0x1F1FFF, 0x1FFFFF}


@dataclass
class Event:
    time: datetime
    id: int
    channel: str
    provider: str
    computer: str
    data: dict

    def get(self, *names):
        for name in names:
            value = self.data.get(name, "")
            if value and value != "-":
                return value
        return ""


@dataclass
class Finding:
    time: str
    severity: str
    technique: str
    title: str
    computer: str
    event_id: int
    detail: str


def parse_time(text):
    # Windows writes 7 fractional digits; Python accepts 6.
    text = re.sub(r"(\.\d{6})\d+", r"\1", text.replace("Z", "+00:00"))
    when = datetime.fromisoformat(text)
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def parse_event(xml):
    root = ET.fromstring(BAD_XML.sub("", xml))
    for node in root.iter():
        node.tag = node.tag.rsplit("}", 1)[-1]
    system = root.find("System")
    data = {}
    for number, node in enumerate(root.iterfind("EventData/Data")):
        data[node.get("Name") or f"param{number + 1}"] = node.text or ""
    user_data = root.find("UserData")
    if user_data is not None:
        data.update({n.tag: n.text.strip() for n in user_data.iter() if n.text and n.text.strip()})
    return Event(parse_time(system.find("TimeCreated").get("SystemTime")), int(system.findtext("EventID")),
                 system.findtext("Channel") or "", system.find("Provider").get("Name") or "",
                 system.findtext("Computer") or "", data)


def split_events(stream):
    """Yield each <Event>...</Event> from a text stream without loading it all."""
    buffer = ""
    while chunk := stream.read(1 << 20):
        buffer += chunk
        while (end := buffer.find("</Event>")) >= 0:
            start = re.search(r"<Event[\s>]", buffer[:end])
            if start:
                yield buffer[start.start():end + 8]
            buffer = buffer[end + 8:]


def read_log(path):
    """Yield raw event XML from a .evtx (Windows only, through wevtutil) or an exported .xml."""
    path = Path(path).resolve(strict=True)
    with open(path, "rb") as f:
        head = f.read(8)
    if head == b"ElfFile\0":
        if sys.platform != "win32":
            raise RuntimeError(f"{path.name}: reading .evtx needs Windows. Export it to XML first (see README).")
        command = ["wevtutil", "qe", str(path), "/lf:true", "/f:xml", "/uni:true"]
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, encoding="utf-16-le", errors="replace") as p:
            yield from split_events(p.stdout)
            error = p.stderr.read()
        if p.returncode:
            raise RuntimeError(f"{path.name}: wevtutil failed ({p.returncode}). {error.strip()}")
        return
    encoding = "utf-16" if head[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    with open(path, encoding=encoding, errors="replace") as f:
        yield from split_events(f)


def decode_powershell(command):
    match = ENCODED.search(command)
    if not match:
        return None
    try:
        text = base64.b64decode(match[1] + "=" * (-len(match[1]) % 4)).decode("utf-16-le")
    except (binascii.Error, UnicodeDecodeError):
        return None
    return text if text.isprintable() or "\n" in text else None


INTERNAL = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "::/127", "fc00::/7", "fe80::/10")]


def is_public(ip):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    address = getattr(address, "ipv4_mapped", None) or address  # ::ffff:10.0.0.5
    return not any(address in network for network in INTERNAL)


def short(text, limit=220):
    text = " ".join(str(text).split())
    return text if len(text) <= limit else text[:limit - 3] + "..."


class Hunter:
    def __init__(self, fail_limit=10, window_minutes=10):
        self.fail_limit = fail_limit
        self.window = timedelta(minutes=window_minutes)
        self.findings = []
        self.failures = defaultdict(deque)  # (computer, source) -> (time, user)
        self.flagged = {}  # (computer, source) -> time of the last failure in the attack
        self.breached = defaultdict(set)  # (computer, source) -> accounts already reported for this attack

    def add(self, e, severity, technique, title, detail):
        when = e.time.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.findings.append(Finding(when, severity, technique, title, e.computer, e.id, short(detail)))

    def check_command(self, e, command, who=""):
        if not command:
            return
        decoded = decode_powershell(command)
        if decoded:
            self.add(e, "high", "T1059.001", "Encoded PowerShell command", f"{who}decoded: {decoded}")
        for text in filter(None, (command, decoded)):
            for pattern, severity, technique, title in COMMANDS:
                if pattern.search(text):
                    self.add(e, severity, technique, title, who + text)
            for pattern, severity, technique, title in SCRIPT:
                if pattern.search(text):
                    self.add(e, severity, technique, title, who + text)

    def feed(self, e):
        channel = e.channel.lower()
        if channel == "security":
            self.security(e)
        elif channel == "system":
            self.system(e)
        elif "sysmon" in channel:
            self.sysmon(e)
        elif "powershell" in channel and e.id == 4104:
            script = e.get("ScriptBlockText")
            for pattern, severity, technique, title in SCRIPT:
                if pattern.search(script):
                    self.add(e, severity, technique, title, script)
        elif "windows defender" in channel:
            if e.id == 1116:
                self.add(e, "high", "T1204", "Defender detected malware", f"{e.get('Threat Name')} {e.get('Path')}")
            elif e.id == 5001:
                self.add(e, "high", "T1562.001", "Defender real-time protection turned off", "")

    def system(self, e):
        if e.id == 104 and "eventlog" in e.provider.lower():
            self.add(e, "high", "T1070.001", "Event log cleared", f"{e.get('Channel')} log cleared by {e.get('SubjectUserName')}")
        elif e.id == 7045:
            self.service(e, e.get("ServiceName"), e.get("ImagePath"))

    def service(self, e, name, path):
        shady = SHADY_PATH.search(path) or "psexesvc" in (name + path).lower()
        self.add(e, "high" if shady else "low", "T1543.003", "Suspicious service installed" if shady else "Service installed", f"{name}: {path}")

    def sysmon(self, e):
        if e.id == 1:
            self.check_command(e, e.get("CommandLine"), f"{e.get('User')} ran ")
        elif e.id == 10 and e.get("TargetImage").lower().endswith("\\lsass.exe"):
            try:
                access = int(e.get("GrantedAccess") or "0", 16)
            except ValueError:
                return
            if access in LSASS_ACCESS:
                self.add(e, "high", "T1003.001", "Process opened LSASS memory", f"{e.get('SourceImage')} access {access:#x}")

    def security(self, e):
        user = "\\".join(filter(None, (e.get("TargetDomainName"), e.get("TargetUserName"))))
        actor = e.get("SubjectUserName")
        if e.id == 1102:
            self.add(e, "critical", "T1070.001", "Security log cleared", f"Cleared by {actor}")
        elif e.id == 4688:
            self.check_command(e, e.get("CommandLine"), f"{actor} ran ")
        elif e.id == 4697:
            self.service(e, e.get("ServiceName"), e.get("ServiceFileName"))
        elif e.id == 4698:
            command = " ".join(re.findall(r"<(?:Command|Arguments)>(.*?)</", e.get("TaskContent"), re.S))
            shady = SHADY_PATH.search(command)
            self.add(e, "high" if shady else "medium", "T1053.005", "Scheduled task created", f"{actor} created {e.get('TaskName')}: {command}")
        elif e.id == 4720:
            self.add(e, "medium", "T1136.001", "User account created", f"{actor} created {user}")
        elif e.id in (4728, 4732, 4756):
            sid = e.get("TargetSid")
            admin = sid == "S-1-5-32-544" or re.fullmatch(r"S-1-5-21-[\d-]+-(512|518|519)", sid)
            self.add(e, "high" if admin else "low", "T1098", "Member added to an admin group" if admin else "Member added to a group",
                     f"{actor} added {e.get('MemberName', 'MemberSid')} to {user}")
        elif e.id == 4625:
            self.failed_logon(e, user)
        elif e.id == 4624:
            self.logon(e, user)

    def failed_logon(self, e, user):
        source = e.get("IpAddress", "WorkstationName")
        if not source:
            return
        key, recent = (e.computer, source), self.failures[(e.computer, source)]
        recent.append((e.time, user.lower()))
        while recent and e.time - recent[0][0] > self.window:
            recent.popleft()
        if key in self.flagged and e.time - self.flagged[key] <= self.window:
            self.flagged[key] = e.time
        elif len(recent) >= self.fail_limit:
            users = {name for _, name in recent}
            spray = len(users) >= max(5, len(recent) // 2)
            self.flagged[key] = e.time
            self.breached.pop(key, None)
            self.add(e, "high", "T1110.003" if spray else "T1110.001", "Password spraying" if spray else "Password brute force",
                     f"{len(recent)} failed logons from {source} against {len(users)} account(s): {', '.join(sorted(users)[:5])}")

    def logon(self, e, user):
        source = e.get("IpAddress")
        key = (e.computer, source)
        last = self.flagged.get(key)
        if last and timedelta(0) <= e.time - last <= timedelta(hours=1) and user.lower() not in self.breached[key]:
            self.breached[key].add(user.lower())
            self.add(e, "critical", "T1078", "Successful logon after password attack", f"{user} logged on from {source} (type {e.get('LogonType')})")
        if e.get("LogonType") == "10" and is_public(source):
            self.add(e, "high", "T1021.001", "RDP logon from a public address", f"{user} from {source}")


def hunt(paths, **options):
    """Read all logs, put events in time order and run the rules."""
    events, skipped = [], 0
    for path in paths:
        for xml in read_log(path):
            try:
                events.append(parse_event(xml))
            except (ET.ParseError, AttributeError, TypeError, ValueError):
                skipped += 1
    events.sort(key=lambda e: e.time)
    hunter = Hunter(**options)
    for event in events:
        hunter.feed(event)
    return hunter.findings, len(events), skipped


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("logs", nargs="+", help=".evtx files (on Windows) or exported .xml files")
    p.add_argument("--min-severity", choices=SEVERITY, default="medium")
    p.add_argument("--fail-limit", type=int, default=10, help="failed logons that count as an attack (default 10)")
    p.add_argument("--window", type=int, default=10, help="time window in minutes (default 10)")
    p.add_argument("--json", metavar="FILE")
    p.add_argument("--csv", metavar="FILE")
    args = p.parse_args(argv)
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="backslashreplace")

    try:
        found, total, skipped = hunt(args.logs, fail_limit=args.fail_limit, window_minutes=args.window)
    except (OSError, RuntimeError) as e:
        p.exit(2, f"error: {e}\n")

    shown = [f for f in found if SEVERITY[f.severity] >= SEVERITY[args.min_severity]]
    print(f"Events read: {total}  unreadable: {skipped}\n")
    for f in shown:
        print(f"{f.time}  {f.severity.upper():8}  {f.technique:9}  {f.title}\n{'':22}{f.computer}  event {f.event_id}  {f.detail}")
    counts = Counter(f.severity for f in shown)
    print("\n" + (", ".join(f"{counts[s]} {s}" for s in reversed(SEVERITY) if counts[s]) or "No findings at this severity") + ".")

    rows = [asdict(f) for f in shown]
    if args.json:
        Path(args.json).write_text(json.dumps(rows, indent=2, ensure_ascii=False), encoding="utf-8")
    if args.csv:
        with open(args.csv, "w", newline="", encoding="utf-8-sig") as out:
            writer = csv.DictWriter(out, Finding.__dataclass_fields__)
            writer.writeheader()
            writer.writerows(rows)


if __name__ == "__main__":
    main()
