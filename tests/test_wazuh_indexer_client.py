
import unittest
from unittest.mock import Mock, call

import requests

from src.connectors.wazuh_indexer_client import WazuhIndexerClient


class TestWazuhIndexerClient(unittest.TestCase):

    def setUp(self):
        self.session = Mock()
        self.client = WazuhIndexerClient(
            base_url="https://127.0.0.1:9200",
            username="test-user",
            password="test-password",
            verify="/tmp/test-ca.pem",
            timeout=10,
            session=self.session,
        )

    @staticmethod
    def make_response(payload, status_code=200):
        response = Mock()
        response.status_code = status_code
        response.json.return_value = payload

        if status_code >= 400:
            response.raise_for_status.side_effect = requests.HTTPError(
                f"HTTP {status_code}"
            )
        else:
            response.raise_for_status.return_value = None

        return response

    def test_configures_basic_auth_and_tls(self):
        self.assertEqual(
            self.session.auth,
            ("test-user", "test-password"),
        )
        self.assertEqual(
            self.session.verify,
            "/tmp/test-ca.pem",
        )

    def test_open_point_in_time(self):
        self.session.request.return_value = self.make_response({
            "pit_id": "pit-test-123"
        })

        pit_id = self.client.open_point_in_time(
            "wazuh-alerts-*",
            keep_alive="2m",
        )

        self.assertEqual(pit_id, "pit-test-123")

        self.session.request.assert_called_once_with(
            "POST",
            "https://127.0.0.1:9200/wazuh-alerts-*/_search/point_in_time",
            timeout=10,
            params={"keep_alive": "2m"},
        )

    def test_paginates_alerts_using_search_after_and_closes_pit(self):
        first_page = {
            "hits": {
                "hits": [
                    {
                        "_id": "alert-1",
                        "_source": {"rule": {"level": 5}},
                        "sort": [1000, "1.0"],
                    },
                    {
                        "_id": "alert-2",
                        "_source": {"rule": {"level": 7}},
                        "sort": [900, "2.0"],
                    },
                ]
            }
        }

        second_page = {
            "hits": {
                "hits": [
                    {
                        "_id": "alert-3",
                        "_source": {"rule": {"level": 10}},
                        "sort": [800, "3.0"],
                    }
                ]
            }
        }

        self.session.request.side_effect = [
            self.make_response({"pit_id": "pit-alerts"}),
            self.make_response(first_page),
            self.make_response(second_page),
            self.make_response({"succeeded": True, "num_freed": 1}),
        ]

        results = list(self.client.iter_alerts(page_size=2))

        self.assertEqual(
            [item["_id"] for item in results],
            ["alert-1", "alert-2", "alert-3"],
        )
        self.assertEqual(
            results[0]["_source"]["rule"]["level"],
            5,
        )
        self.assertEqual(len(results), 3)

        calls = self.session.request.call_args_list

        self.assertEqual(len(calls), 4)

        first_search_body = calls[1].kwargs["json"]
        second_search_body = calls[2].kwargs["json"]

        self.assertEqual(
            first_search_body["sort"],
            WazuhIndexerClient.ALERTS_SORT,
        )
        self.assertNotIn("search_after", first_search_body)

        self.assertEqual(
            second_search_body["search_after"],
            [900, "2.0"],
        )
        self.assertEqual(
            second_search_body["pit"]["id"],
            "pit-alerts",
        )

        self.assertEqual(calls[3].args[0], "DELETE")
        self.assertEqual(
            calls[3].kwargs["json"],
            {"pit_id": ["pit-alerts"]},
        )

    def test_uses_vulnerability_sort_order(self):
        self.session.request.side_effect = [
            self.make_response({"pit_id": "pit-vulnerabilities"}),
            self.make_response({
                "hits": {
                    "hits": [
                        {
                            "_id": "vuln-1",
                            "_source": {
                                "vulnerability": {"id": "CVE-2026-0001"}
                            },
                            "sort": [
                                1000,
                                "CVE-2026-0001",
                                "002",
                                "package-a",
                                "1.0",
                            ],
                        }
                    ]
                }
            }),
            self.make_response({"succeeded": True, "num_freed": 1}),
        ]

        results = list(
            self.client.iter_vulnerabilities(page_size=10)
        )

        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["_id"], "vuln-1")

        search_body = self.session.request.call_args_list[1].kwargs["json"]

        self.assertEqual(
            search_body["sort"],
            WazuhIndexerClient.VULNERABILITIES_SORT,
        )

    def test_closes_pit_when_search_fails(self):
        self.session.request.side_effect = [
            self.make_response({"pit_id": "pit-error"}),
            self.make_response(
                {"error": "simulated server error"},
                status_code=500,
            ),
            self.make_response({"succeeded": True, "num_freed": 1}),
        ]

        with self.assertRaises(requests.HTTPError):
            list(self.client.iter_alerts(page_size=10))

        calls = self.session.request.call_args_list

        self.assertEqual(len(calls), 3)
        self.assertEqual(calls[-1].args[0], "DELETE")
        self.assertEqual(
            calls[-1].kwargs["json"],
            {"pit_id": ["pit-error"]},
        )

    def test_rejects_invalid_page_size(self):
        with self.assertRaises(ValueError):
            list(self.client.iter_alerts(page_size=0))

        self.session.request.assert_not_called()

    def test_rejects_missing_pit_id(self):
        self.session.request.return_value = self.make_response({})

        with self.assertRaises(ValueError):
            self.client.open_point_in_time("wazuh-alerts-*")

    def test_rejects_invalid_search_response(self):
        self.session.request.side_effect = [
            self.make_response({"pit_id": "pit-invalid"}),
            self.make_response({"unexpected": {}}),
            self.make_response({"succeeded": True, "num_freed": 1}),
        ]

        with self.assertRaises(ValueError):
            list(self.client.iter_alerts(page_size=10))

        self.assertEqual(
            self.session.request.call_args_list[-1].args[0],
            "DELETE",
        )

    def test_close_closes_session(self):
        self.client.close()
        self.session.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
