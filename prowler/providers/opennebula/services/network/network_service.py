from pydantic import BaseModel
from prowler.providers.opennebula.lib.service.service import ApiText, OpennebulaService, is_public_address
import ipaddress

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
                # An address range with IPv6 only has no IP: it is skipped
                # (IPv6 ranges are not evaluated).
                address_ranges = [
                    {
                        "ip_start": ar.IP,
                        "size": ar.SIZE
                    } for ar in (getattr(ar_pool, "AR", None) or [])
                    if getattr(ar, "IP", None)
                ]
                self.vnets.append(VNet(
                    id=vn.ID,
                    name=vn.NAME,
                    bridge=vn.BRIDGE,
                    vn_mad=vn.VN_MAD,
                    uid=vn.UID,
                    gid=vn.GID,
                    public_ips=self.__has_public_ips__(address_ranges)
                ))
            except Exception as error:
                self.record_unread(f"virtual network {getattr(vn, 'ID', '?')}", error)

    def __has_public_ips__(self, address_ranges):
        """Tell if any address of the ranges is public (globally routable)."""
        for ar in address_ranges:
            start_ip = ipaddress.ip_address(ar["ip_start"])
            for ip_offset in range(int(ar["size"])):
                if is_public_address(start_ip + ip_offset):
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
