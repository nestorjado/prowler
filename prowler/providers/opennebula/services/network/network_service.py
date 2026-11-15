from pydantic import BaseModel
from prowler.providers.opennebula.lib.service.service import (
    ApiText,
    OpennebulaService,
    network_has_public_address,
    range_has_public_address,
)

# Attributes of an address range with the prefix of its IPv6 addresses.
# OpenNebula builds the addresses from the prefix, of 64 bits, and the MAC.
IPV6_PREFIX_ATTRIBUTES = ("GLOBAL_PREFIX", "ULA_PREFIX")
IPV6_PREFIX_LENGTH = 64
# Attributes of an address range with the first address of a range that has
# as many addresses as its SIZE
FIRST_ADDRESS_ATTRIBUTES = ("IP", "IP6")


class NetworkService(OpennebulaService):
    def __init__(self, provider):
        super().__init__(provider)
        self.vnets: list[VNet] = []
        self.__get_vnets__()

    def __get_vnets__(self):
        try:
            vnpool = self.client.vnpool.info(-2, -1, -1)
            api_vnets = getattr(vnpool, "VNET", None) or []
        except Exception as error:
            self.record_unread("the virtual networks", error)
            return

        for vn in api_vnets:
            # One virtual network that cannot be read must not hide the others
            try:
                ar_pool = getattr(vn, "AR_POOL", None)
                address_ranges = getattr(ar_pool, "AR", None) or []
                self.vnets.append(VNet(
                    id=vn.ID,
                    name=vn.NAME,
                    bridge=vn.BRIDGE,
                    vn_mad=vn.VN_MAD,
                    uid=vn.UID,
                    gid=vn.GID,
                    public_ips=any(
                        self.__has_public_ips__(address_range)
                        for address_range in address_ranges
                    )
                ))
            except Exception as error:
                self.record_unread(f"virtual network {getattr(vn, 'ID', '?')}", error)

    @staticmethod
    def __has_public_ips__(address_range) -> bool:
        """Tell if an address range holds any public (globally routable) address.

        IPv4 and IPv6 are evaluated, and the range is never walked address by
        address: the cost does not depend on its size.
        """
        size = getattr(address_range, "SIZE", None)
        for attribute in FIRST_ADDRESS_ATTRIBUTES:
            first_address = getattr(address_range, attribute, None)
            if first_address and range_has_public_address(first_address, size):
                return True
        for attribute in IPV6_PREFIX_ATTRIBUTES:
            prefix = getattr(address_range, attribute, None)
            if not prefix:
                continue
            prefix = str(prefix).strip()
            if "/" not in prefix:
                prefix = f"{prefix}/{IPV6_PREFIX_LENGTH}"
            if network_has_public_address(prefix):
                return True
        return False


class VNet(BaseModel):
    # The API binding returns the ID, the owner and the group as numbers
    id: ApiText
    name: str
    bridge: str
    vn_mad: str
    uid: ApiText
    gid: ApiText
    public_ips: bool
