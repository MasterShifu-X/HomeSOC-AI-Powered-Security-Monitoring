import os
import tempfile
import unittest

from unittest.mock import patch

from scripts import database


class TestDatabase(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

        self.data_dir = os.path.join(self.temp_dir.name, "data")
        self.database_path = os.path.join(
            self.data_dir, "test_analysis.db"
        )

        self.data_patch = patch.object(
            database, "DATA_DIR", self.data_dir
        )
        self.path_patch = patch.object(
            database, "DATABASE_PATH", self.database_path
        )

        self.data_patch.start()
        self.path_patch.start()

    def tearDown(self):
        self.path_patch.stop()
        self.data_patch.stop()
        self.temp_dir.cleanup()

    def sample_event(self):
        return {
            "_time": "2026-12-25T10:00:00",
            "host": "TEST-WINDOWS",
            "EventCode": "4625",
            "Detection_Name": "Test Brute Force Detection",
            "SourceIp": "192.0.2.10",
            "TargetUserName": "TEST_USER",
            "FailedAttempts": 5,
        }

    def sample_analysis(self):
        return {
            "risk_score": 40,
            "risk_level": "MEDIUM",
            "alert_name": "Test Security Analysis",
            "summary": "Test analysis record.",
            "mitre_techniques": ["T1110"],
            "recommended_actions": ["Review authentication logs."],
            "confidence": "HIGH",
        }

    def test_database_initialization(self):
        database.initialize_database()

        self.assertTrue(os.path.exists(self.database_path))

    def test_save_and_retrieve_analysis(self):
        record_id = database.save_analysis(
            self.sample_event(),
            self.sample_analysis(),
            event_key="test-event-001",
        )

        self.assertIsNotNone(record_id)

        latest = database.get_latest_analysis()

        self.assertEqual(latest["risk_score"], 40)
        self.assertEqual(latest["risk_level"], "MEDIUM")
        self.assertEqual(latest["event_id"], "4625")

    def test_duplicate_event_prevention(self):
        first_id = database.save_analysis(
            self.sample_event(),
            self.sample_analysis(),
            event_key="test-event-duplicate",
        )

        second_id = database.save_analysis(
            self.sample_event(),
            self.sample_analysis(),
            event_key="test-event-duplicate",
        )

        self.assertIsNotNone(first_id)
        self.assertIsNone(second_id)

        history = database.get_analysis_history()

        self.assertEqual(len(history), 1)

    def test_analysis_history(self):
        database.save_analysis(
            self.sample_event(),
            self.sample_analysis(),
            event_key="test-history-001",
        )

        history = database.get_analysis_history(limit=10)

        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["alert_name"], "Test Security Analysis")


if __name__ == "__main__":
    unittest.main()
