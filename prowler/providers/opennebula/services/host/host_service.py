from pydantic import BaseModel
from prowler.providers.opennebula.lib.service.service import ApiText, OpennebulaService, describe_error
from prowler.lib.logger import logger

class HostService(OpennebulaService):
    def __init__(self, provider):
        super().__init__(provider)
        self.hosts: list[Host] = []
        self.__get_hosts__()

    def __get_hosts__(self):
        try:
            hostpool = self.client.hostpool.info()
            for host in hostpool.HOST:
                online = str(host.STATE) == "2"
                healthy = online
                version = None
                template = getattr(host, "TEMPLATE", None)
                if isinstance(template, dict):
                    # pyone returns the template as a dict
                    version = template.get("VERSION")
                elif hasattr(template, "VERSION"):
                    version = template.VERSION
                host_share = getattr(host, "HOST_SHARE", None)
                self.hosts.append(Host(
                    id=host.ID,
                    name=host.NAME,
                    state=host.STATE,
                    im_mad=host.IM_MAD,
                    vm_mad=host.VM_MAD,
                    version=version,
                    total_cpu=self.__int_or_none__(host_share, "MAX_CPU"),
                    used_cpu=self.__int_or_none__(host_share, "CPU_USAGE"),
                    total_mem=self.__int_or_none__(host_share, "MAX_MEM"),
                    used_mem=self.__int_or_none__(host_share, "MEM_USAGE"),
                    running_vms=self.__int_or_none__(host_share, "RUNNING_VMS"),
                    online=online,
                    healthy=healthy
                ))
        except Exception as error:
            logger.error(f"Error al obtener información de hosts: {describe_error(error)}")

    @staticmethod
    def __int_or_none__(host_share, attribute):
        """Value of a HOST_SHARE attribute as int, or None when it is missing."""
        value = getattr(host_share, attribute, None)
        return int(value) if value is not None else None

class Host(BaseModel):
    # The API binding returns the ID and the state as numbers
    id: ApiText
    name: str
    state: ApiText
    im_mad: str
    vm_mad: str
    version: str | None = None
    total_cpu: int | None = None
    used_cpu: int | None = None
    total_mem: int | None = None
    used_mem: int | None = None
    running_vms: int | None = None
    online: bool = False
    healthy: bool = True
