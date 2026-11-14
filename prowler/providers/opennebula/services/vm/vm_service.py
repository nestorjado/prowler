from pydantic import BaseModel, Field
from prowler.providers.opennebula.lib.service.service import ApiText, OpennebulaService, describe_error
from prowler.lib.logger import logger

class VMService(OpennebulaService):
    def __init__(self, provider):
        super().__init__(provider)
        self.vms: list[VM] = []
        self.__get_vms__()

    def __get_vms__(self):
        try:
            # Primero, obtenemos la lista de IDs de todas las VMs
            vmpool = self.client.vmpool.info(-2, -1, -1, -1)  # All VMs
            vm_ids = [vm.ID for vm in vmpool.VM]
            for vm_id in vm_ids:
                vm = self.client.vm.info(vm_id)
                template_raw = getattr(vm.TEMPLATE, "_attributes", vm.TEMPLATE)
                context = {}
                if isinstance(template_raw, dict):
                    # An empty CONTEXT is returned as None
                    context = template_raw.get("CONTEXT") or {}
                elif hasattr(template_raw, "CONTEXT"):
                    context_attr = getattr(template_raw, "CONTEXT")
                    context = getattr(context_attr, "_attributes", context_attr) or {}

                self.vms.append(VM(
                    id=vm.ID,
                    name=vm.NAME,
                    uname=vm.UNAME,
                    gname=vm.GNAME,
                    state=vm.STATE,
                    context=context,
                    template_raw=template_raw
                ))

        except Exception as error:
            logger.error(f"Error al obtener máquinas virtuales: {describe_error(error)}")

class VM(BaseModel):
    # The API binding returns the ID and the state as numbers
    id: ApiText
    name: str
    uname: str
    gname: str
    state: ApiText
    # May hold secrets (CONTEXT values): used by the checks, but kept out of
    # dict() and repr() so they never reach the report resource, the output
    # files or the logs.
    context: dict = Field(exclude=True, repr=False)
    template_raw: dict = Field(exclude=True, repr=False)
