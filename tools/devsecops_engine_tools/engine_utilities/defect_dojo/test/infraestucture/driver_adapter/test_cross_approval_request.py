from unittest.mock import Mock

import pytest

from devsecops_engine_tools.engine_utilities.defect_dojo.infraestructure.driver_adapters.cross_approval_request import (
    CrossApprovalRequestRestConsumer,
)


@pytest.mark.parametrize(
    "host,next_url",
    [
        (
            "https://dojo.example",
            "https://dojo.example/api/v2/crossapproval_requests/?limit=2&offset=2",
        ),
        (
            "https://dojo.example",
            "http://dojo.example/api/v2/crossapproval_requests/?limit=2&offset=2",
        ),
        (
            "https://dojo.example",
            "/api/v2/crossapproval_requests/?limit=2&offset=2",
        ),
        (
            "http://dojo.example",
            "http://dojo.example/api/v2/crossapproval_requests/?limit=2&offset=2",
        ),
    ],
)
def test_get_cross_approval_requests_follows_next_page(host, next_url):
    session = Mock()
    session._token = "token"
    session._host = host
    session._instance = Mock()
    first_page = Mock(status_code=200)
    first_page.json.return_value = {
        "count": 2,
        "next": next_url,
        "results": [{"status": "approved", "exclusions": [{"id": "CVE-1"}]}],
    }
    second_page = Mock(status_code=200)
    second_page.json.return_value = {
        "count": 2,
        "next": None,
        "results": [{"status": "approved", "exclusions": [{"id": "CVE-2"}]}],
    }
    session._instance.get.side_effect = [first_page, second_page]

    response = CrossApprovalRequestRestConsumer(session).get_cross_approval_requests()

    assert [request.status for request in response.results] == ["approved", "approved"]
    assert session._instance.get.call_count == 2
    first_call = session._instance.get.call_args_list[0]
    assert first_call.args[0] == f"{host}/api/v2/crossapproval_requests/"
    assert first_call.kwargs["headers"] == {
        "Authorization": "Token token",
        "Accept": "application/json",
    }
    assert first_call.kwargs["params"] == {"status": "approved"}
    second_call = session._instance.get.call_args_list[1]
    assert second_call.args[0] == f"{host}/api/v2/crossapproval_requests/?limit=2&offset=2"