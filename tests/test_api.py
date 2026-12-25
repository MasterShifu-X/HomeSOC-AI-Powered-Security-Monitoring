import unittest
from unittest.mock import patch

from api import app as api_module


class TestHomeSOCAPI(unittest.TestCase):

    def setUp(self):
        api_module.app.config["TESTING"] = True
        self.client = api_module.app.test_client()

    def test_health_endpoint(self):
        response = self.client.get("/api/health")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["status"], "online")

    @patch("api.app.get_latest_analysis")
    def test_latest_analysis(self, mock_latest):
        mock_latest.return_value = {
            "id": 1,
            "risk_score": 40,
            "risk_level": "MEDIUM",
            "mitre_techniques": '["T1110"]',
            "recommended_actions": '["Review authentication logs."]',
        }

        response = self.client.get("/api/latest")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["risk_score"], 40)
        self.assertEqual(response.json["mitre_techniques"], ["T1110"])
        self.assertEqual(
            response.json["recommended_actions"],
            ["Review authentication logs."]
        )

    @patch("api.app.get_latest_analysis")
    def test_latest_analysis_not_found(self, mock_latest):
        mock_latest.return_value = None

        response = self.client.get("/api/latest")

        self.assertEqual(response.status_code, 404)
        self.assertEqual(
            response.json["message"],
            "No analysis available"
        )

    @patch("api.app.get_analysis_history")
    def test_analysis_history(self, mock_history):
        mock_history.return_value = [
            {
                "id": 1,
                "risk_score": 40,
                "risk_level": "MEDIUM",
                "mitre_techniques": '["T1110"]',
                "recommended_actions": '["Review authentication logs."]',
            }
        ]

        response = self.client.get("/api/history?limit=10")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json["total"], 1)
        self.assertEqual(len(response.json["results"]), 1)

    def test_analysis_history_invalid_limit(self):
        response = self.client.get("/api/history?limit=600")

        self.assertEqual(response.status_code, 400)


if __name__ == "__main__":
    unittest.main()
