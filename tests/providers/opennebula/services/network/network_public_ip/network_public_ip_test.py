from tests.providers.opennebula.opennebula_fixtures import run_check
from tests.providers.opennebula.services.network.conftest import (
    VNET_NAME,
    make_network_client,
    make_vnet,
)

MODULE = (
    "prowler.providers.opennebula.services.network.network_public_ip.network_public_ip"
)
CLASS = "network_public_ip"
CLIENT = "network_client"


def run_with_vnets(vnets):
    return run_check(MODULE, CLASS, CLIENT, make_network_client(vnets))


class TestNetworkPublicIp:
    def test_no_vnets(self):
        result = run_with_vnets([])

        assert len(result) == 0

    def test_vnet_without_public_ips_pass(self):
        result = run_with_vnets([make_vnet(public_ips=False)])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert VNET_NAME in result[0].status_extended
        assert result[0].resource_name == VNET_NAME
        assert result[0].resource_id == "5"

    def test_vnet_with_public_ips_fail(self):
        result = run_with_vnets([make_vnet(public_ips=True)])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert VNET_NAME in result[0].status_extended

    def test_one_finding_per_vnet(self):
        result = run_with_vnets(
            [
                make_vnet(name="private-net", vnet_id="1", public_ips=False),
                make_vnet(name="public-net", vnet_id="2", public_ips=True),
            ]
        )

        assert [finding.status for finding in result] == ["PASS", "FAIL"]
        assert [finding.resource_name for finding in result] == [
            "private-net",
            "public-net",
        ]
