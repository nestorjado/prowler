from types import SimpleNamespace
from unittest import mock

from tests.providers.opennebula.opennebula_fixtures import (
    import_service_module,
    set_mocked_opennebula_provider,
)

NETWORK_SERVICE_MODULE = "prowler.providers.opennebula.services.network.network_service"

VNET_NAME = "private-net"


def make_vnet(public_ips=False, name=VNET_NAME, vnet_id="5", unevaluated_ranges=None):
    network_service = import_service_module(NETWORK_SERVICE_MODULE)
    return network_service.VNet(
        id=vnet_id,
        name=name,
        bridge="br0",
        vn_mad="bridge",
        uid="0",
        gid="0",
        public_ips=public_ips,
        unevaluated_ranges=unevaluated_ranges or [],
    )


def make_network_client(vnets):
    network_client = mock.MagicMock()
    network_client.vnets = vnets
    return network_client


def ipv4_range_xml(first_ip, size, ar_id=0):
    return (
        f"<AR><AR_ID>{ar_id}</AR_ID><IP>{first_ip}</IP><SIZE>{size}</SIZE>"
        "<TYPE>IP4</TYPE></AR>"
    )


def ipv6_range_xml(size=100, ar_id=1, global_prefix="2001:db8::", ula_prefix=None):
    """An address range with IPv6 only: it has no IP element.

    The addresses are built from the prefixes (of 64 bits) and the MAC.
    """
    prefixes = ""
    if global_prefix:
        prefixes += f"<GLOBAL_PREFIX>{global_prefix}</GLOBAL_PREFIX>"
    if ula_prefix:
        prefixes += f"<ULA_PREFIX>{ula_prefix}</ULA_PREFIX>"
    return (
        f"<AR><AR_ID>{ar_id}</AR_ID><MAC>02:00:0a:00:00:01</MAC><SIZE>{size}</SIZE>"
        f"<TYPE>IP6</TYPE>{prefixes}</AR>"
    )


def ipv6_static_range_xml(ar_id=2, ip6=None):
    """A static IPv6 range. The binding of the pool of pyone 7.2.0 has no IP6
    element, so the address may not reach the service."""
    address = f"<IP6>{ip6}</IP6><PREFIX_LENGTH>64</PREFIX_LENGTH>" if ip6 else ""
    return (
        f"<AR><AR_ID>{ar_id}</AR_ID><SIZE>10</SIZE><TYPE>IP6_STATIC</TYPE>"
        f"{address}</AR>"
    )


def dual_stack_range_xml(first_ip, size, global_prefix, ar_id=0):
    """An address range with IPv4 and IPv6 (type IP4_6)."""
    return (
        f"<AR><AR_ID>{ar_id}</AR_ID><IP>{first_ip}</IP><SIZE>{size}</SIZE>"
        f"<TYPE>IP4_6</TYPE><GLOBAL_PREFIX>{global_prefix}</GLOBAL_PREFIX></AR>"
    )


def vnet_xml(address_ranges="", vnet_id=5, name=VNET_NAME):
    """XML of a virtual network as the OpenNebula API returns it."""
    return (
        f"<VNET><ID>{vnet_id}</ID><UID>0</UID><GID>0</GID><UNAME>oneadmin</UNAME>"
        f"<GNAME>oneadmin</GNAME><NAME>{name}</NAME><BRIDGE>br0</BRIDGE>"
        f"<VN_MAD>bridge</VN_MAD><AR_POOL>{address_ranges}</AR_POOL>"
        "<TEMPLATE/></VNET>"
    )


def make_network_service(api_vnets, pool_error=None):
    """Build a real NetworkService on top of a mocked OpenNebula API client."""
    network_service = import_service_module(NETWORK_SERVICE_MODULE)
    provider = set_mocked_opennebula_provider()
    provider.session.client.vnpool.info.return_value = SimpleNamespace(VNET=api_vnets)
    if pool_error is not None:
        provider.session.client.vnpool.info.side_effect = pool_error
    return network_service.NetworkService(provider)
