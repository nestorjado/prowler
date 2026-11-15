import time

from tests.providers.opennebula.opennebula_fixtures import parse_api_xml
from tests.providers.opennebula.services.network.conftest import (
    VNET_NAME,
    dual_stack_range_xml,
    ipv6_static_range_xml,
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
            vnet_xml(ipv4_range_xml("93.184.216.10", 5))
        )

        assert network_service.vnets[0].public_ips is True

    # An address is public when it is globally routable: the ranges that are
    # not private but cannot be reached from the Internet are not reported.
    def test_ranges_that_are_not_globally_routable(self):
        first_addresses = [
            "127.0.0.1",  # loopback
            "169.254.10.1",  # link-local
            "100.64.0.1",  # shared address space (carrier-grade NAT)
            "192.0.2.1",  # documentation
            "198.18.0.1",  # benchmarking
        ]

        network_service = make_network_service_from_xml(
            *[
                vnet_xml(ipv4_range_xml(address, 20), vnet_id=index, name=address)
                for index, address in enumerate(first_addresses)
            ]
        )

        assert {vnet.name: vnet.public_ips for vnet in network_service.vnets} == {
            address: False for address in first_addresses
        }

    def test_public_address_in_the_middle_of_the_range(self):
        # 10.255.255.250 + 10 addresses reaches 11.0.0.3
        network_service = make_network_service_from_xml(
            vnet_xml(ipv4_range_xml("10.255.255.250", 10))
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
                + ipv4_range_xml("93.184.216.1", 5, ar_id=1)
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
            vnet_xml(ipv4_range_xml("93.184.216.10", 5), vnet_id=2, name="public-net"),
        )

        assert [vnet.name for vnet in network_service.vnets] == [
            "ipv6-net",
            "public-net",
        ]
        assert [vnet.public_ips for vnet in network_service.vnets] == [False, True]

    # IPv6 ranges were not evaluated: a network with a global IPv6 prefix
    # was reported as not using public addresses.
    def test_ipv6_global_prefix_is_public(self):
        network_service = make_network_service_from_xml(
            vnet_xml(ipv6_range_xml(global_prefix="2a00:1450:4003:80f::"))
        )

        assert network_service.vnets[0].public_ips is True

    def test_ipv6_prefixes_that_are_not_public(self):
        network_service = make_network_service_from_xml(
            vnet_xml(
                ipv6_range_xml(global_prefix=None, ula_prefix="fd12:3456:789a::"),
                vnet_id=1,
                name="ula",
            ),
            vnet_xml(
                ipv6_range_xml(global_prefix="2001:db8:1::"),
                vnet_id=2,
                name="documentation",
            ),
        )

        assert [vnet.public_ips for vnet in network_service.vnets] == [False, False]

    def test_dual_stack_range_with_private_ipv4_and_global_ipv6(self):
        network_service = make_network_service_from_xml(
            vnet_xml(dual_stack_range_xml("10.0.0.1", 50, "2a00:1450:4003:80f::"))
        )

        assert network_service.vnets[0].public_ips is True

    def test_dual_stack_range_without_public_addresses(self):
        network_service = make_network_service_from_xml(
            vnet_xml(dual_stack_range_xml("10.0.0.1", 50, "2001:db8:1::"))
        )

        assert network_service.vnets[0].public_ips is False

    # H015: the service walked the range address by address
    def test_huge_private_range_takes_no_time(self):
        start = time.perf_counter()
        network_service = make_network_service_from_xml(
            vnet_xml(ipv4_range_xml("10.0.0.0", 2**24))
        )

        assert network_service.vnets[0].public_ips is False
        assert time.perf_counter() - start < 1

    # A static IPv6 range whose address does not reach the service cannot be
    # evaluated: it must not count as a range without public addresses.
    def test_ipv6_static_range_without_address_is_not_evaluated(self):
        network_service = make_network_service_from_xml(
            vnet_xml(ipv4_range_xml("10.0.0.1", 5, ar_id=0) + ipv6_static_range_xml(ar_id=2))
        )

        vnet = network_service.vnets[0]
        assert vnet.public_ips is False
        assert vnet.unevaluated_ranges == ["2"]

    def test_ranges_that_can_be_evaluated_are_not_listed(self):
        network_service = make_network_service_from_xml(
            vnet_xml(ipv4_range_xml("10.0.0.1", 5) + ipv6_range_xml(ar_id=1))
        )

        assert network_service.vnets[0].unevaluated_ranges == []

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
            "unevaluated_ranges",
            "vn_mad",
        ]
