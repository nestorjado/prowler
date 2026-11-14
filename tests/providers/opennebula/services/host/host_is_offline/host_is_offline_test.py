from tests.providers.opennebula.opennebula_fixtures import run_check
from tests.providers.opennebula.services.host.conftest import (
    HOST_NAME,
    make_host,
    make_host_client,
)

MODULE = "prowler.providers.opennebula.services.host.host_is_offline.host_is_offline"
CLASS = "host_is_offline"
CLIENT = "host_client"


def run_with_hosts(hosts):
    return run_check(MODULE, CLASS, CLIENT, make_host_client(hosts))


class TestHostIsOffline:
    def test_no_hosts(self):
        result = run_with_hosts([])

        assert len(result) == 0

    def test_host_online_pass(self):
        result = run_with_hosts([make_host(state="2", online=True)])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert HOST_NAME in result[0].status_extended
        assert result[0].resource_name == HOST_NAME
        assert result[0].resource_id == "0"

    def test_host_in_error_fail(self):
        result = run_with_hosts([make_host(state="3", online=False)])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert HOST_NAME in result[0].status_extended
        assert "state=3" in result[0].status_extended

    def test_one_finding_per_host(self):
        result = run_with_hosts(
            [
                make_host(name="node1", host_id="0", state="2", online=True),
                make_host(name="node2", host_id="1", state="4", online=False),
            ]
        )

        assert [finding.status for finding in result] == ["PASS", "FAIL"]
        assert [finding.resource_name for finding in result] == ["node1", "node2"]
