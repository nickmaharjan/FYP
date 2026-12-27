"""One message, call or visit reported by several tools is linked and shown once, without losing any record."""
import unittest

from mobile_df import items, printable
from mobile_df.core import artifact, named_time, time_column, timestamp_from
from mobile_df.summary import case_overview

AT = "2026-01-02T03:04:05.250000+00:00"
MS = 1767323045250


def make(source, values, table=None, output=None, path="x"):
    detail = {"table": table, "values": values} if table else values
    stamp, basis = timestamp_from(values)
    return artifact(source, "row", path, detail, stamp, basis, provenance={"output": output} if output else {"table": table})


def sms(row=1, path="data/data/mmssms.db", body="Hello  there"):
    return make("sqlite", {"_id": row, "address": "+15551234567", "date": MS, "type": 1, "body": body}, "sms", path=path)


ALEAPP_SMS = make("aleapp", {"Date": AT, "Address": "5551234567", "Body": "Hello there", "MSG ID": "1"}, output="t/SMS Messages.tsv")
GOOGLE = make("aleapp", {"Message Timestamp": AT, "Message": "Hello there"}, output="t/GoogleMessages.tsv")
MVT = make("mvt", {"body": "Hello there", "date": MS}, output="t/sms.json")


class TimeColumnTests(unittest.TestCase):
    def test_event_times_are_recognized_by_name(self):
        for name, value in (("Call Date", AT), ("purchase_time", MS), ("createTime", MS), ("timestamp_ms", MS),
                            ("DATE_TIME", MS * 1000), ("start_walltime", MS // 1000)):
            with self.subTest(name=name):
                self.assertTrue(timestamp_from({"id": 1, name: value})[0].startswith("2026-01-02T03:04:05"))

    def test_other_columns_and_unsafe_values_are_not_times(self):
        for name, value in (("expiration_time", MS), ("next_alarm_time", MS), ("Time Zone", AT), ("runtime", MS),
                            ("timeline_chunk_id", MS), ("updated", MS), ("duration_time", MS), ("time_spent", MS),
                            ("Call Date", "2026-01-02 03:04:05"), ("start_time", 96), ("time", True),
                            ("Timestamp Last Modified", AT)):
            with self.subTest(name=name):
                self.assertIsNone(named_time(name, value))
        self.assertEqual(time_column("Visit Timestamp"), ("visit", "timestamp"))

    def test_known_names_still_win_over_similar_ones(self):
        self.assertIn("date:", timestamp_from({"created_time": MS - 10**7, "date": MS})[1])


class SameItemTests(unittest.TestCase):
    def test_one_sms_from_three_tools_is_one_item_with_every_record_kept(self):
        findings = [GOOGLE, MVT, sms(), ALEAPP_SMS, sms(path="data/user/0/mmssms.db")]
        shown, others = items.merge(findings)
        self.assertEqual(len(shown), 1)
        self.assertEqual(shown[0]["source"], "sqlite", "the database row is the best record")
        self.assertEqual(len(others[id(shown[0])]), 4)
        self.assertEqual(items.sources(shown[0], others), "sqlite, aleapp, mvt")
        [link] = items.correlations(findings)
        self.assertEqual((link["type"], sorted(link["finding_ids"])), ("message", sorted(f["id"] for f in findings)))

    def test_different_time_text_or_number_stay_separate(self):
        later = make("sqlite", {"_id": 2, "date": MS + 1000, "body": "Hello there"}, "sms")
        self.assertEqual(len(items.group([sms(), later, sms(3, body="Hello their")])), 3)
        call = lambda number: make("sqlite", {"number": number, "date": MS, "duration": 5}, "calls")
        dialer = make("aleapp", {"Call Date": AT, "Partner": "5551234567"}, output="t/Call logs .tsv")
        self.assertEqual([len(g) for g in items.group([call("+15551234567"), dialer, call("5557654321")])], [2, 1])

    def test_a_message_really_sent_twice_is_two_items(self):
        self.assertEqual(len(items.group([sms(1), sms(2)])), 2)
        self.assertEqual(len(items.group([ALEAPP_SMS, dict(ALEAPP_SMS)])), 1, "identical rows are copies")

    def test_records_without_time_or_content_are_never_merged(self):
        empty = make("sqlite", {"_id": 1, "date": MS, "body": ""}, "sms")
        undated = make("sqlite", {"_id": 1, "body": "Hello there"}, "sms")
        findings = [empty, undated, dict(undated)]
        self.assertEqual(items.merge(findings), (findings, {}))

    def test_summary_and_printable_report_count_items_once(self):
        visit = [make("aleapp", {"Visit Timestamp": AT, "URL": "https://a.example/"}, output="t/Web Visits.tsv"),
                 make("sqlite", {"url": "https://a.example/", "last_visit_time": MS}, "urls")]
        result = {"case_id": "C", "findings": [sms(), ALEAPP_SMS, GOOGLE, MVT] + visit, "integrity": {"status": "verified"}}
        self.assertIn("there are 1 text message and 1 web visit.", case_overview(result)["headline"])
        page = printable.render(result)
        self.assertIn("Messages: 1 of 1 shown (3 repeats of the same items merged)", page)
        self.assertIn("sqlite, aleapp, mvt", page)


if __name__ == "__main__":
    unittest.main()
