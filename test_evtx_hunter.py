import base64
import contextlib
import io
import json
import os
import tempfile
import unittest

import evtx_hunter as eh
import make_sample as ms


def run(*xml, **options):
    hunter = eh.Hunter(**options)
    for item in xml:
        hunter.feed(eh.parse_event(item))
    return hunter.findings


class EvtxHunterTest(unittest.TestCase):
    def titles(self, *xml, **options):
        return [f.title for f in run(*xml, **options)]

    def write(self, text, encoding="utf-8"):
        handle, path = tempfile.mkstemp()
        self.addCleanup(os.remove, path)
        with os.fdopen(handle, "w", encoding=encoding) as f:
            f.write(text)
        return path

    def test_story_finds_every_stage_in_order(self):
        path = self.write("<Events>" + "".join(ms.story()) + "</Events>")
        found, total, skipped = eh.hunt([path])
        self.assertEqual((total, skipped), (len(ms.story()), 0))
        self.assertEqual([f.title for f in found if f.severity != "low"], [
            "Password brute force", "Successful logon after password attack", "RDP logon from a public address",
            "Encoded PowerShell command", "Download and execute in memory", "User account created",
            "Member added to an admin group", "Suspicious service installed", "Scheduled task created",
            "LSASS memory dump", "Shadow copies deleted (common before ransomware)", "Security log cleared"])

    def test_normal_activity_is_quiet(self):
        self.assertEqual([f for f in run(*ms.story()[:4]) if f.severity != "low"], [])

    def test_brute_force_needs_the_window(self):
        def fails(gap):
            return [ms.event(i * gap, 4625, TargetUserName="bob", IpAddress="10.0.0.9") for i in range(12)]
        self.assertEqual(self.titles(*fails(5)), ["Password brute force"])
        self.assertEqual(self.titles(*fails(120)), [])

    def test_spraying_is_told_apart(self):
        spray = [ms.event(i, 4625, TargetUserName=f"user{i}", IpAddress="10.0.0.9") for i in range(10)]
        self.assertEqual(self.titles(*spray), ["Password spraying"])

    def test_break_in_is_reported_once_per_account(self):
        def fails(start):
            return [ms.event(start + i, 4625, TargetUserName="bob", IpAddress="10.0.0.9") for i in range(10)]

        def logons(start, user, count):
            return [ms.event(start + i, 4624, TargetUserName=user, IpAddress="10.0.0.9", LogonType=3) for i in range(count)]
        found = run(*fails(0), *logons(20, "bob", 50), *logons(100, "backup", 5))
        self.assertEqual([f.detail.split()[0] for f in found if f.severity == "critical"], ["bob", "backup"])
        # A new attack two hours later is reported again.
        found = run(*fails(0), *logons(20, "bob", 5), *fails(7200), *logons(7220, "bob", 5))
        self.assertEqual(len([f for f in found if f.severity == "critical"]), 2)

    def test_success_from_another_address_is_not_linked(self):
        fails = [ms.event(i, 4625, TargetUserName="bob", IpAddress="10.0.0.9") for i in range(10)]
        self.assertEqual(self.titles(*fails, ms.event(30, 4624, TargetUserName="bob", IpAddress="10.0.0.8", LogonType=3)), ["Password brute force"])

    def test_powershell_parameters_that_are_not_encoded(self):
        for command in ("powershell.exe -ExecutionPolicy Bypass -File C:\\scripts\\inventory.ps1", "powershell -enc notbase64!!"):
            self.assertIsNone(eh.decode_powershell(command))

    def test_every_spelling_of_encoded_command(self):
        # Windows PowerShell 5.1 runs all of these. The last three start with a long dash instead of a hyphen.
        text = base64.b64encode("Write-Output works".encode("utf-16-le")).decode()
        for flag in ("-e", "-ec", "-en", "-enc", "-enco", "-EncodedCommand", "/enc", "\u2013enc", "\u2014enc", "\u2015enc"):
            self.assertEqual(eh.decode_powershell(f"powershell.exe -NoProfile {flag} {text}"), "Write-Output works", ascii(flag))

    def test_defender_and_sysmon(self):
        self.assertEqual(self.titles(
            ms.event(0, 1116, "Microsoft-Windows-Windows Defender/Operational", Threat__Name="Trojan:Win32/Test", Path="C:\\x"),
            ms.event(1, 10, "Microsoft-Windows-Sysmon/Operational", TargetImage="C:\\Windows\\System32\\lsass.exe", SourceImage="C:\\t.exe", GrantedAccess="0x1010"),
            ms.event(2, 10, "Microsoft-Windows-Sysmon/Operational", TargetImage="C:\\Windows\\System32\\lsass.exe", SourceImage="C:\\ok.exe", GrantedAccess="0x1000"),
        ), ["Defender detected malware", "Process opened LSASS memory"])

    def test_control_characters_and_broken_events(self):
        good = ms.event(0, 4720, TargetUserName="x&#x1;y")
        path = self.write(good.replace("&amp;#x1;", "&#x1;") + "<Event><System></Event>" + ms.event(1, 4720, TargetUserName="z"))
        found, total, skipped = eh.hunt([path])
        self.assertEqual((len(found), total, skipped), (2, 2, 1))

    def test_public_addresses(self):
        for ip, public in (("203.0.113.66", True), ("10.0.0.5", False), ("::ffff:192.168.1.4", False), ("::1", False), ("fe80::1", False), ("LOCAL", False)):
            self.assertEqual(eh.is_public(ip), public, ip)

    def test_utf16_export(self):
        self.assertEqual(eh.hunt([self.write(ms.event(0, 1102), "utf-16")])[1], 1)

    def test_event_split_across_reads(self):
        class Slow(io.StringIO):
            def read(self, _=None):
                return super().read(7)
        xml = [ms.event(i, 4720) for i in range(3)]
        self.assertEqual(list(eh.split_events(Slow("".join(xml)))), xml)

    def test_cli_filters_and_writes_json(self):
        path, out = self.write("".join(ms.story())), self.write("")
        with contextlib.redirect_stdout(io.TextIOWrapper(io.BytesIO())):
            eh.main([path, "--min-severity", "critical", "--json", out])
        with open(out, encoding="utf-8") as f:
            self.assertEqual({row["severity"] for row in json.load(f)}, {"critical"})


if __name__ == "__main__":
    unittest.main()
