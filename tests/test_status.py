import time
import unittest
from unittest.mock import patch

from idrac import CERT_SHA256, HOST, MEMORY, SEL, DataError, Redfish, classify, sample
from server import Monitor


class FixtureRedfish(Redfish):
    def __init__(self, responses, memory_xml=None):
        super().__init__(HOST, "fixture", "fixture", CERT_SHA256)
        self.responses = responses
        self.memory_xml = memory_xml

    def request(self, method, path, deadline, **kwargs):
        if method == "POST" and path == "/wsman" and b"DCIM_MemoryView" in kwargs["body"]:
            return self.memory_xml or b"<Empty><EndOfSequence/></Empty>"
        raise AssertionError(f"Unexpected fixture request: {method} {path}")

    def get(self, path, deadline):
        answer = self.responses[path]
        if isinstance(answer, Exception):
            raise answer
        return answer


class StatusTests(unittest.TestCase):
    def test_zero_capacity_or_missing_status_is_not_absent(self):
        row = {"DeviceLocator": "DIMM A1", "CapacityMiB": 0, "Status": {"State": "Enabled", "Health": "OK"}}
        self.assertEqual(classify(row)[1]["kind"], "unknown")
        row["Status"] = {"State": "Absent"}
        self.assertEqual(classify(row)[1]["kind"], "absent")

    def test_slot_with_conflicting_ids_is_not_classified(self):
        row = {"DeviceLocator": "DIMM A1", "Id": "DIMM.Socket.B1", "Status": {"State": "Enabled", "Health": "OK"}}
        self.assertIsNone(classify(row))

    def test_legacy_dell_link_current_status_and_historical_sel(self):
        legacy = MEMORY + "/iDRAC.Embedded.1#DIMMSlotA1"
        absent = MEMORY + "/DIMM.Socket.B10"
        client = FixtureRedfish({
            MEMORY: {"Members": [{"@odata.id": legacy}, {"@odata.id": absent}, {"Id": "DIMM.Socket.A5", "Status": {"State": "Disabled"}}]},
            legacy.replace("#", "%23"): {"CapacityMiB": 16384, "Status": {"State": "Enabled", "Health": "OK"}},
            absent: {"Status": {"State": "Absent"}},
            SEL: {"Members": [{"Message": "A memory error was detected on DIMM A1.", "MessageId": "IDRAC.MEM0001", "Created": "2026-11-09T01:02:03Z"},
                              {"Message": "NIC A3 link changed.", "MessageId": "NIC0001"}]},
        })
        rows, events, known, failures = sample(client)
        self.assertEqual({slot: row["kind"] for slot, row in rows.items()}, {"A1": "online", "A5": "disabled", "B10": "absent"})
        self.assertEqual((known, failures, len(events), events[0]["slots"]), (3, 0, 1, ["A1"]))
        self.assertIsNone(client.link("https://192.168.0.99" + legacy, MEMORY))

    def test_disconnection_keeps_timestamped_post_snapshot(self):
        client = FixtureRedfish({MEMORY: DataError("unreachable", "当前无法连接。")})
        monitor = Monitor(client)
        self.assertTrue(monitor.refresh())
        self.assertEqual(monitor.result["mode"], "snapshot")
        self.assertEqual(monitor.result["connection"], "unreachable")
        self.assertEqual(monitor.result["slots"]["A3"]["kind"], "failed")
        self.assertNotIn("A1", monitor.result["slots"])

    def test_dell_inventory_reports_capacity_without_guessing_health(self):
        xml = b'''<Envelope><DCIM_MemoryView><FQDD>DIMM.Socket.A3</FQDD><Size>4096</Size><PrimaryStatus>0</PrimaryStatus></DCIM_MemoryView>
        <DCIM_MemoryView><FQDD>DIMM.Socket.B1</FQDD><Size>4096</Size><PrimaryStatus>1</PrimaryStatus><LastSystemInventoryTime>20201030154441.000000+000</LastSystemInventoryTime></DCIM_MemoryView><EndOfSequence/></Envelope>'''
        client = FixtureRedfish({SEL: {"Members": []}}, memory_xml=xml)
        monitor = Monitor(client)
        self.assertTrue(monitor.refresh())
        self.assertEqual(monitor.result["connection"], "partial")
        self.assertEqual(monitor.result["inventoryAt"], "2020-10-30T15:44:41+00:00")
        self.assertTrue(monitor.result["inventoryOld"])
        self.assertEqual(monitor.result["slots"]["B1"]["kind"], "online")
        a3 = monitor.result["slots"]["A3"]
        self.assertEqual((a3["kind"], a3["capacityMiB"], a3["reportedPresent"]), ("unknown", 4096, True))
        self.assertNotIn("A5", monitor.result["slots"])

    def test_logs_only_never_overwrite_current_slots(self):
        client = FixtureRedfish({MEMORY: {"Members": []}, SEL: {"Members": [{"Message": "Memory error at DIMM B2."}]}})
        monitor = Monitor(client)
        self.assertTrue(monitor.refresh())
        self.assertEqual(monitor.result["mode"], "snapshot")
        self.assertEqual(monitor.result["events"][0]["slots"], ["B2"])
        self.assertNotIn("B2", monitor.result["slots"])

    def test_pin_mismatch_never_sends_credentials(self):
        client = Redfish(HOST, "fixture", "fixture", CERT_SHA256)
        with patch("idrac.http.client.HTTPSConnection") as constructor:
            conn = constructor.return_value
            conn.sock.getpeercert.return_value = b"unexpected certificate"
            with self.assertRaises(DataError) as ctx:
                client.get(MEMORY, time.monotonic() + 2)
            self.assertEqual(ctx.exception.code, "certificate")
            conn.request.assert_not_called()


if __name__ == "__main__":
    unittest.main()
