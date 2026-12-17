"""Run with python3 -B test_alerts.py from this directory."""

from email import policy
from email.parser import BytesParser
import unittest

from alerts import EXPECTED, alert, example, summarize
from check_inbox import matches


class AlertTests(unittest.TestCase):
    def test_clean_and_repeat_results(self):
        self.assertEqual(len(set(EXPECTED)), 14)
        rows = example("clean")
        self.assertIsNone(alert(rows))
        self.assertIsNone(alert(rows + rows[::-1]))

    def test_every_check_can_go_missing_or_mismatch(self):
        for index, name in enumerate(EXPECTED):
            with self.subTest(check=name):
                rows = example("clean")
                row = rows.pop(index)
                self.assertEqual(summarize(rows), (1, 0))
                row[1] = "mismatch"
                self.assertEqual(summarize(rows + [row, row]), (0, 1))

    def test_reject_invalid_batches_without_echoing_input(self):
        private = "sample.txt\r\nBcc: unexpected@example.invalid"
        conflicting = example("clean") + [[EXPECTED[0], "mismatch"]]
        for bad in (None, {}, [None], [[private, "passed"]], [[EXPECTED[0], private]],
                    [[EXPECTED[0], "passed", private]], conflicting):
            with self.assertRaises(ValueError) as error:
                alert(bad)
            self.assertNotIn(private, str(error.exception))

    def test_email_for_every_total(self):
        # For 14 slots, there are 120 possible triples of counts including all-pass.
        messages = set()
        for missing in range(15):
            for wrong in range(15 - missing):
                passed = 14 - missing - wrong
                rows = example("clean")[:14 - missing]
                for row in rows[:wrong]:
                    row[1] = "mismatch"
                if passed == 14:
                    self.assertIsNone(alert(rows))
                    continue
                raw = alert(rows).as_bytes()
                self.assertEqual(raw, alert(rows[::-1]).as_bytes())
                msg = BytesParser(policy=policy.default).parsebytes(raw)
                self.assertFalse(msg.defects)
                self.assertEqual(msg.get_content_type(), "text/plain")
                self.assertEqual(set(msg.keys()), {
                    "Subject", "Content-Type", "Content-Transfer-Encoding", "MIME-Version"
                })
                self.assertEqual("missing" in msg["Subject"], bool(missing))
                self.assertEqual("mismatch" in msg["Subject"], bool(wrong))
                lines = msg.get_content().splitlines()
                self.assertEqual(lines[:3], [
                    f"Passed {passed} of 14 checks.",
                    f"Missing results {missing}.",
                    f"Restore mismatches {wrong}.",
                ])
                self.assertEqual("Hold the build" in msg.get_content(), bool(wrong))
                self.assertEqual("Recover the missing" in msg.get_content(), bool(missing))
                messages.add(raw)
        self.assertEqual(len(messages), 119)


class InboxTests(unittest.TestCase):
    def test_delivered_message(self):
        message = {
            "subject": "[OpenEncrypt] mismatch and missing result",
            "text": ("Passed 12 of 14 checks.\r\nMissing results 1.\r\n"
                     "Restore mismatches 1.\r\n\r\n"
                     "Hold the build and inspect the local restore comparison.\r\n"
                     "Recover the missing test results before reviewing this build.\r\n"),
        }
        response = {"result": "success", "count": 1, "emails": [message]}
        self.assertTrue(matches(response))
        for change in ({"result": "fail"}, {"count": 2}, {"emails": []},
                       {"emails": [message, message]}, {"emails": [None]},
                       {"emails": [dict(message, subject="Other alert")]},
                       {"emails": [dict(message, text=message["text"].replace("12", "13"))]}):
            self.assertFalse(matches({**response, **change}))


if __name__ == "__main__":
    unittest.main()
