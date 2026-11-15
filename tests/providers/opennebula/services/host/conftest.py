from types import SimpleNamespace
from unittest import mock

from tests.providers.opennebula.opennebula_fixtures import (
    import_service_module,
    set_mocked_opennebula_provider,
)

HOST_SERVICE_MODULE = "prowler.providers.opennebula.services.host.host_service"

HOST_NAME = "node1"
# Host states of OpenNebula used in the tests
HOST_STATE_MONITORED = 2
HOST_STATE_ERROR = 3
HOST_STATE_DISABLED = 4


def make_host(
    name=HOST_NAME,
    host_id="0",
    state="2",
    online=True,
    total_cpu=800,
    used_cpu=100,
    total_mem=8000000,
    used_mem=1000000,
):
    host_service = import_service_module(HOST_SERVICE_MODULE)
    return host_service.Host(
        id=host_id,
        name=name,
        state=state,
        im_mad="kvm",
        vm_mad="kvm",
        version="7.2.0",
        total_cpu=total_cpu,
        used_cpu=used_cpu,
        total_mem=total_mem,
        used_mem=used_mem,
        running_vms=1,
        online=online,
        healthy=online,
    )


def make_host_client(hosts, audit_config=None):
    host_client = mock.MagicMock()
    host_client.hosts = hosts
    host_client.audit_config = audit_config or {}
    return host_client


def host_xml(host_id=0, name=HOST_NAME, state=HOST_STATE_MONITORED, version="7.2.0"):
    """XML of a host as the OpenNebula API returns it."""
    template = f"<VERSION>{version}</VERSION>" if version else ""
    return (
        f"<HOST><ID>{host_id}</ID><NAME>{name}</NAME><STATE>{state}</STATE>"
        "<PREV_STATE>2</PREV_STATE><IM_MAD>kvm</IM_MAD><VM_MAD>kvm</VM_MAD>"
        "<CLUSTER_ID>0</CLUSTER_ID><CLUSTER>default</CLUSTER>"
        "<HOST_SHARE><MEM_USAGE>1048576</MEM_USAGE><CPU_USAGE>100</CPU_USAGE>"
        "<TOTAL_MEM>8000000</TOTAL_MEM><TOTAL_CPU>800</TOTAL_CPU>"
        "<MAX_MEM>8000000</MAX_MEM><MAX_CPU>800</MAX_CPU>"
        "<RUNNING_VMS>1</RUNNING_VMS></HOST_SHARE>"
        f"<VMS><ID>3</ID></VMS><TEMPLATE>{template}</TEMPLATE></HOST>"
    )


def make_host_service(api_hosts, pool_error=None):
    """Build a real HostService on top of a mocked OpenNebula API client."""
    host_service = import_service_module(HOST_SERVICE_MODULE)
    provider = set_mocked_opennebula_provider()
    provider.session.client.hostpool.info.return_value = SimpleNamespace(HOST=api_hosts)
    if pool_error is not None:
        provider.session.client.hostpool.info.side_effect = pool_error
    return host_service.HostService(provider)
