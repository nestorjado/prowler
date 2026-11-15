from pydantic import BaseModel, Field
from prowler.providers.opennebula.lib.service.service import ApiText, OpennebulaService

class VMService(OpennebulaService):
    def __init__(self, provider):
        super().__init__(provider)
        self.vms: list[VM] = []
        self.__get_vms__()

    def __get_vms__(self):
        try:
            # First, the list of the IDs of all the VMs
            vmpool = self.client.vmpool.info(-2, -1, -1, -1)  # All VMs
            vm_ids = [vm.ID for vm in (getattr(vmpool, "VM", None) or [])]
        except Exception as error:
            self.record_unread("the VMs", error)
            return

        for vm_id in vm_ids:
            # One VM that cannot be read (for example, because it was deleted
            # after the list was read) must not hide the others
            try:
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
                self.record_unread(f"VM {vm_id}", error)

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
