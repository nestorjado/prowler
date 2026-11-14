from tests.providers.opennebula.opennebula_fixtures import parse_api_xml
from tests.providers.opennebula.services.network.conftest import (
    VNET_NAME,
    ipv4_range_xml,
    ipv6_range_xml,
    make_network_service,
    make_vnet,
    vnet_xml,
)


def make_network_service_from_xml(*vnets_xml):
    vnet_pool = parse_api_xml(f"<VNET_POOL>{''.join(vnets_xml)}</VNET_POOL>")
    return make_network_service(vnet_pool.VNET)


class TestNetworkService:
    def test_no_vnets(self):
        network_service = make_network_service([])

        assert network_service.vnets == []

    # H017: pyone returns the ID, the owner and the group as numbers.
    def test_get_vnets_from_api_xml(self):
        network_service = make_network_service_from_xml(
            vnet_xml(ipv4_range_xml("192.168.1.10", 10))
        )

        assert len(network_service.vnets) == 1
        vnet = network_service.vnets[0]
        assert vnet.id == "5"
        assert vnet.name == VNET_NAME
        assert vnet.bridge == "br0"
        assert vnet.vn_mad == "bridge"
        assert vnet.uid == "0"
        assert vnet.gid == "0"
        assert vnet.public_ips is False

    def test_private_ranges(self):
        network_service = make_network_service_from_xml(
            vnet_xml(ipv4_range_xml("10.0.0.1", 20), vnet_id=1, name="a"),
            vnet_xml(ipv4_range_xml("172.16.0.1", 20), vnet_id=2, name="b"),
            vnet_xml(ipv4_range_xml("192.168.0.1", 20), vnet_id=3, name="c"),
        )

        assert [vnet.public_ips for vnet in network_service.vnets] == [
            False,
            False,
            False,
        ]

    def test_public_range(self):
        network_service = make_network_service_from_xml(
            vnet_xml(ipv4_range_xml("203.0.113.10", 5))
        )

        assert network_service.vnets[0].public_ips is True

    def test_range_that_leaves_the_private_space(self):
        # 192.168.255.250 + 10 addresses goes beyond 192.168.0.0/16
        network_service = make_network_service_from_xml(
            vnet_xml(ipv4_range_xml("192.168.255.250", 10))
        )

        assert network_service.vnets[0].public_ips is True

    def test_several_ranges_one_public(self):
        network_service = make_network_service_from_xml(
            vnet_xml(
                ipv4_range_xml("10.0.0.1", 5, ar_id=0)
                + ipv4_range_xml("198.51.100.1", 5, ar_id=1)
            )
        )

        assert network_service.vnets[0].public_ips is True

    def test_vnet_without_address_ranges(self):
        network_service = make_network_service_from_xml(vnet_xml())

        assert len(network_service.vnets) == 1
        assert network_service.vnets[0].public_ips is False

    # An address range with IPv6 only has no IP: it must not make the service
    # lose this virtual network and the ones that follow it.
    def test_ipv6_only_range_does_not_break_the_service(self):
        network_service = make_network_service_from_xml(
            vnet_xml(ipv6_range_xml(), vnet_id=1, name="ipv6-net"),
            vnet_xml(ipv4_range_xml("203.0.113.10", 5), vnet_id=2, name="public-net"),
        )

        assert [vnet.name for vnet in network_service.vnets] == [
            "ipv6-net",
            "public-net",
        ]
        assert [vnet.public_ips for vnet in network_service.vnets] == [False, True]

    def test_vnet_ids_as_number_or_text(self):
        assert make_vnet(vnet_id=5).id == "5"
        assert make_vnet(vnet_id="5").id == "5"

    # H009: a virtual network carries no secrets.
    def test_vnet_dict(self):
        assert sorted(make_vnet().dict()) == [
            "bridge",
            "gid",
            "id",
            "name",
            "public_ips",
            "uid",
            "vn_mad",
        ]
