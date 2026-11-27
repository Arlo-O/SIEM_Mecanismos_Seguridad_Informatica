
import unittest
from unittest.mock import Mock

import requests

from src.connectors.wazuh_api_client import WazuhAPIClient


class TestWazuhAPIClient(unittest.TestCase):

    def setUp(self):
        self.session = Mock()
        self.client = WazuhAPIClient(
            base_url="https://localhost:55000",
            username="test-user",
            password="test-password",
            verify=True,
            timeout=10,
            session=self.session,
        )

    def test_authenticate_stores_bearer_token(self):
        response = Mock()
        response.json.return_value = {
            "data": {"token": "test-jwt"}
        }
        self.session.post.return_value = response

        result = self.client.authenticate()

        self.assertIsNone(result)
        self.assertTrue(self.client._authenticated)
        self.session.headers.update.assert_called_once_with({
            "Authorization": "Bearer test-jwt"
        })

        self.session.post.assert_called_once_with(
            "https://localhost:55000/security/user/authenticate",
            auth=("test-user", "test-password"),
            timeout=10,
        )

    def test_get_agents_extracts_items(self):
        response = Mock()
        response.status_code = 200
        response.json.return_value = {
            "data": {
                "affected_items": [
                    {"id": "001", "name": "ws-01"},
                    {"id": "002", "name": "srv-lab"},
                ],
                "total_affected_items": 2,
            }
        }
        self.session.get.return_value = response

        self.client._authenticated = True

        items = self.client.get_agents(limit=10, offset=0)

        self.assertEqual(len(items), 2)
        self.assertEqual(items[0]["id"], "001")
        self.assertEqual(items[1]["id"], "002")

        self.session.get.assert_called_once()
        params = self.session.get.call_args.kwargs["params"]
        self.assertEqual(params, {"limit": 10, "offset": 0})

    def test_renews_token_after_401(self):
        self.client._authenticated = True

        first_response = Mock()
        first_response.status_code = 401

        second_response = Mock()
        second_response.status_code = 200
        second_response.json.return_value = {
            "data": {
                "affected_items": [],
                "total_affected_items": 0,
            }
        }

        auth_response = Mock()
        auth_response.json.return_value = {
            "data": {"token": "new-token"}
        }

        self.session.get.side_effect = [
            first_response,
            second_response,
        ]
        self.session.post.return_value = auth_response

        items = self.client.get_agents()

        self.assertEqual(items, [])
        self.assertTrue(self.client._authenticated)
        self.assertEqual(self.session.get.call_count, 2)
        self.session.post.assert_called_once()

        self.session.headers.update.assert_called_once_with({
            "Authorization": "Bearer new-token"
        })

    def test_http_error_is_propagated(self):
        self.client._authenticated = True

        response = Mock()
        response.status_code = 500
        response.raise_for_status.side_effect = (
            requests.HTTPError("Server error")
        )
        self.session.get.return_value = response

        with self.assertRaises(requests.HTTPError):
            self.client.get_agents()

    def test_iter_sca_checks_paginates(self):
        self.client._authenticated = True

        first_response = Mock()
        first_response.status_code = 200
        first_response.json.return_value = {
            "data": {
                "affected_items": [
                    {"id": 1},
                    {"id": 2},
                ],
                "total_affected_items": 3,
            }
        }

        second_response = Mock()
        second_response.status_code = 200
        second_response.json.return_value = {
            "data": {
                "affected_items": [
                    {"id": 3},
                ],
                "total_affected_items": 3,
            }
        }

        self.session.get.side_effect = [
            first_response,
            second_response,
        ]

        results = list(
            self.client.iter_sca_checks(
                agent_id="001",
                policy_id="cis_win11_enterprise",
                page_size=2,
            )
        )

        self.assertEqual(
            [item["id"] for item in results],
            [1, 2, 3],
        )
        self.assertEqual(self.session.get.call_count, 2)

        first_params = self.session.get.call_args_list[0].kwargs["params"]
        second_params = self.session.get.call_args_list[1].kwargs["params"]

        self.assertEqual(first_params["offset"], 0)
        self.assertEqual(second_params["offset"], 2)

    def test_invalid_page_size_is_rejected(self):
        with self.assertRaises(ValueError):
            list(
                self.client.iter_sca_checks(
                    agent_id="001",
                    policy_id="cis_win11_enterprise",
                    page_size=0,
                )
            )

    def test_close_closes_session(self):
        self.client.close()
        self.session.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
