from types import SimpleNamespace
from unittest import mock

from tests.providers.opennebula.opennebula_fixtures import (
    import_service_module,
    set_mocked_opennebula_provider,
)

VM_SERVICE_MODULE = "prowler.providers.opennebula.services.vm.vm_service"

VM_NAME = "db-server"
# Recognizable test secret, so a fragment cannot appear by coincidence.
CONTEXT_SECRET = "Vd6Kq1Zr8Lm3Xp5J"

CONTEXT_WITH_SECRET = {
    "NETWORK": "YES",
    "SSH_PUBLIC_KEY": "$USER[SSH_PUBLIC_KEY]",
    "DB_PASSWORD": CONTEXT_SECRET,
}
CONTEXT_WITHOUT_SECRET = {
    "NETWORK": "YES",
    "SSH_PUBLIC_KEY": "$USER[SSH_PUBLIC_KEY]",
    "DB_PASSWORD": "$DB_PASSWORD",
}


def make_vm(context=None, name=VM_NAME, vm_id="42", state="3"):
    vm_service = import_service_module(VM_SERVICE_MODULE)
    context = context if context is not None else {}
    return vm_service.VM(
        id=vm_id,
        name=name,
        uname="alice",
        gname="users",
        state=state,
        context=context,
        template_raw={"CONTEXT": context, "CPU": "1"},
    )


def make_vm_client(vms):
    vm_client = mock.MagicMock()
    vm_client.vms = vms
    return vm_client


def make_api_vm(template, vm_id="42", name=VM_NAME, state="3"):
    """A VM as returned by ``vm.info(id)`` (and listed in ``vmpool.info().VM``)."""
    return SimpleNamespace(
        ID=vm_id,
        NAME=name,
        UNAME="alice",
        GNAME="users",
        STATE=state,
        TEMPLATE=template,
    )


def make_vm_service(api_vms, vms_by_id=None, pool_error=None):
    """Build a real VMService on top of a mocked OpenNebula API client."""
    vm_service = import_service_module(VM_SERVICE_MODULE)
    provider = set_mocked_opennebula_provider()
    provider.session.client.vmpool.info.return_value = SimpleNamespace(VM=api_vms)
    if pool_error is not None:
        provider.session.client.vmpool.info.side_effect = pool_error
    if vms_by_id is None:
        vms_by_id = {vm.ID: vm for vm in api_vms}
    provider.session.client.vm.info.side_effect = lambda vm_id: vms_by_id[vm_id]
    return vm_service.VMService(provider)


def vm_xml(context=None, vm_id=42, name=VM_NAME, state=3):
    """XML of a VM as the OpenNebula API returns it.

    ``context`` is a dict; None leaves the CONTEXT section out and an empty
    dict writes it empty.
    """
    context_xml = ""
    if context is not None:
        values = "".join(f"<{key}>{value}</{key}>" for key, value in context.items())
        context_xml = f"<CONTEXT>{values}</CONTEXT>"
    return (
        f"<VM><ID>{vm_id}</ID><UID>2</UID><GID>1</GID><UNAME>alice</UNAME>"
        f"<GNAME>users</GNAME><NAME>{name}</NAME><STATE>{state}</STATE>"
        f"<LCM_STATE>3</LCM_STATE><TEMPLATE><CPU>1</CPU>{context_xml}"
        "<NIC><IP>10.0.0.2</IP></NIC></TEMPLATE><USER_TEMPLATE/></VM>"
    )
