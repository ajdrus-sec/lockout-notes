from dataclasses import replace
from datetime import datetime, timedelta, timezone
from pathlib import Path
import unittest

from lockout import Event, correlate, parse, report

SAMPLE = Path(__file__).with_name("shift.xml")
TIME = datetime(2026, 4, 14, 6, 9, 10, tzinfo=timezone.utc)
LOCK = Event(TIME, "line04", "dc01", 102, 4740, "(unknown)")
BAD = Event(TIME - timedelta(seconds=5), "LINE04", "dc01", 101, 4776, "PACK-02")


class Lockouts(unittest.TestCase):
    def counts(self, *events):
        return [dict(sources) for _, sources in correlate(events, 10)]

    def test_reverse_export_and_already_locked_status(self):
        self.assertEqual(self.counts(*parse(SAMPLE)), [{"PACK-02": 2}])

    def test_shorter_window_changes_the_ticket(self):
        self.assertIn("bad password: 1", report(parse(SAMPLE), 1))

    def test_overlap_between_exports(self):
        self.assertEqual(self.counts(BAD, LOCK, BAD, LOCK), [{"PACK-02": 1}])

    def test_record_numbers_are_not_global(self):
        other = replace(BAD, computer="dc02", workstation="DESK-03")
        self.assertEqual(self.counts(BAD, other, LOCK), [{"PACK-02": 1, "DESK-03": 1}])

    def test_conflicting_copy(self):
        with self.assertRaisesRegex(ValueError, "conflicting record"):
            self.counts(BAD, replace(BAD, user="other"))

    def test_left_boundary_is_inclusive(self):
        attempt = replace(BAD, time=TIME - timedelta(minutes=10))
        self.assertEqual(self.counts(LOCK, attempt), [{"PACK-02": 1}])
        earlier = replace(attempt, time=attempt.time - timedelta(microseconds=1))
        self.assertEqual(self.counts(LOCK, earlier), [{}])

    def test_dont_borrow_from_another_account_or_the_future(self):
        self.assertEqual(self.counts(LOCK, replace(BAD, user="line05"),
                                     replace(BAD, record=103, time=TIME + timedelta(seconds=1))), [{}])

    def test_a_second_lock_starts_a_new_case(self):
        later = replace(LOCK, time=TIME + timedelta(minutes=2), record=110)
        self.assertEqual(self.counts(later, LOCK, BAD), [{"PACK-02": 1}, {}])

    def test_empty_export_is_not_an_error(self):
        self.assertIn("No 4740", report([], 10))
