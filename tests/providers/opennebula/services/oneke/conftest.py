import json
from unittest import mock

from tests.providers.opennebula.opennebula_fixtures import (
    import_service_module,
    parse_api_xml,
    set_mocked_opennebula_provider,
)

ONEKE_SERVICE_MODULE = "prowler.providers.opennebula.services.oneke.oneke_service"

SERVICE_ID = 5
SERVICE_NAME = "Service OneKE 1.33"
# Recognizable test secret, so a fragment cannot appear by coincidence.
USER_INPUT_SECRET = "Hw3Zk8Qd5Tn1Vb7C"

# States of a OneFlow service used in the tests
STATE_DEPLOYING = 1
STATE_RUNNING = 2
STATE_WARNING = 4
STATE_FAILED_DEPLOYING = 7
STATE_SCALING = 8

PRIVATE_ADDRESS = "10.0.0.11"
PUBLIC_ADDRESS = "93.184.216.34"

# Permissions of a document: owner use and manage, nothing for the rest
OWNER_ONLY = "110000000"


def body_node(vm_id, role_name, index):
    """A node of a role, as in the service body of the OpenNebula 7.2 docs."""
    return {
        "deploy_id": vm_id,
        "vm_info": {
            "VM": {
                "ID": str(vm_id),
                "UID": "0",
                "GID": "0",
                "UNAME": "oneadmin",
                "GNAME": "oneadmin",
                "NAME": f"{role_name}_{index}_(service_{SERVICE_ID})",
            }
        },
    }


def body_role(name, vm_ids, cardinality=None, state=STATE_RUNNING):
    return {
        "name": name,
        "state": state,
        "type": "vm",
        "cardinality": len(vm_ids) if cardinality is None else cardinality,
        "template_id": 0,
        "on_hold": False,
        "min_vms": 1,
        "elasticity_policies": [],
        "scheduled_policies": [],
        "template_contents": {},
        "nodes": [body_node(vm_id, name, index) for index, vm_id in enumerate(vm_ids)],
        "last_vmname": len(vm_ids),
    }


def service_body(
    state=STATE_RUNNING,
    vnf=(10,),
    master=(11,),
    worker=(12,),
    storage=(),
    name=SERVICE_NAME,
    roles=None,
):
    """Body of a OneKE service.

    It follows the example of a running service of "OneFlow Services
    Management" (OpenNebula 7.2 documentation), with the four roles that the
    OneKE documentation gives to the service: vnf, master, worker and storage.
    """
    if roles is None:
        roles = [
            body_role("vnf", list(vnf)),
            body_role("master", list(master)),
            body_role("worker", list(worker)),
            body_role("storage", list(storage)),
        ]
    return {
        "name": name,
        "description": "",
        "state": state,
        "deployment": "straight",
        "roles": roles,
        "shutdown_action": "terminate-hard",
        "on_hold": False,
        "ready_status_gate": True,
        "automatic_deletion": False,
        "registration_time": 1728498178,
        "start_time": 1728498179,
        "networks_values": [{"Public": {"id": "0"}}, {"Private": {"id": "1"}}],
        # Values given by the user when the service was created
        "user_inputs_values": {"ONEAPP_K8S_EXTRA_SANS": USER_INPUT_SECRET},
        "log": [
            {"timestamp": 1728498185, "severity": "I", "message": "New state: RUNNING"}
        ],
    }


def document_xml(
    body=None,
    document_id=SERVICE_ID,
    name=SERVICE_NAME,
    permissions=OWNER_ONLY,
    raw_body=None,
):
    """XML of a OneFlow service as a document of the OpenNebula API.

    ``permissions`` holds the nine bits in the order of the API: owner use,
    manage and admin, then group and then other.
    """
    if raw_body is None:
        raw_body = json.dumps(body if body is not None else service_body())
    bits = dict(
        zip(
            (
                "OWNER_U",
                "OWNER_M",
                "OWNER_A",
                "GROUP_U",
                "GROUP_M",
                "GROUP_A",
                "OTHER_U",
                "OTHER_M",
                "OTHER_A",
            ),
            permissions,
        )
    )
    permissions_xml = "".join(f"<{key}>{bit}</{key}>" for key, bit in bits.items())
    return (
        f"<DOCUMENT><ID>{document_id}</ID><UID>0</UID><GID>0</GID>"
        f"<UNAME>oneadmin</UNAME><GNAME>oneadmin</GNAME><NAME>{name}</NAME>"
        f"<TYPE>100</TYPE><PERMISSIONS>{permissions_xml}</PERMISSIONS>"
        f"<TEMPLATE><BODY><![CDATA[{raw_body}]]></BODY></TEMPLATE></DOCUMENT>"
    )


def document_pool_xml(*documents_xml):
    return f"<DOCUMENT_POOL>{''.join(documents_xml)}</DOCUMENT_POOL>"


def nic_xml(address, network="private", tag="NIC", attribute="IP"):
    return (
        f"<{tag}><{attribute}>{address}</{attribute}><NETWORK>{network}</NETWORK>"
        f"<NETWORK_ID>1</NETWORK_ID><NIC_ID>0</NIC_ID></{tag}>"
    )


def vm_xml(vm_id, nics_xml=None):
    """XML of a VM of the service, with its network interfaces."""
    if nics_xml is None:
        nics_xml = nic_xml(PRIVATE_ADDRESS)
    return (
        f"<VM><ID>{vm_id}</ID><UID>0</UID><GID>0</GID><UNAME>oneadmin</UNAME>"
        f"<GNAME>oneadmin</GNAME><NAME>vm-{vm_id}</NAME><STATE>3</STATE>"
        f"<LCM_STATE>3</LCM_STATE><TEMPLATE>{nics_xml}<CPU>1</CPU></TEMPLATE></VM>"
    )


def make_oneke_service(documents_xml, vms_xml=None, pool_error=None):
    """Build a real OneKEService on top of a mocked OpenNebula API client.

    Args:
        documents_xml: XML of each document returned by ``documentpool.info``.
        vms_xml: dict of VM ID -> XML returned by ``vm.info(id)``. A VM that
            is not in the dict has one private NIC; None as XML makes the
            call fail.
        pool_error: exception raised by ``documentpool.info``.
    """
    oneke_service = import_service_module(ONEKE_SERVICE_MODULE)
    provider = set_mocked_opennebula_provider()
    client = provider.session.client
    if pool_error is not None:
        client.documentpool.info.side_effect = pool_error
    else:
        client.documentpool.info.return_value = parse_api_xml(
            document_pool_xml(*documents_xml)
        )
    vms_xml = vms_xml or {}

    def vm_info(vm_id):
        xml = vms_xml.get(vm_id, vm_xml(vm_id))
        if xml is None:
            raise RuntimeError("VM not found")
        return parse_api_xml(xml)

    client.vm.info.side_effect = vm_info
    return oneke_service.OneKEService(provider), client


def make_service(
    state=STATE_RUNNING,
    vnf=1,
    master=1,
    worker=1,
    storage=0,
    permissions=OWNER_ONLY,
    public_nodes=(),
    unread_nodes=(),
    name=SERVICE_NAME,
    service_id=str(SERVICE_ID),
    cardinalities=None,
    without_roles=(),
):
    """A OneKE cluster as the service builds it, for the tests of the checks.

    Args:
        vnf, master, worker, storage: number of nodes of each role.
        public_nodes: names of the nodes (``<role>_<index>``) with a NIC that
            has a public address.
        unread_nodes: names of the nodes whose VM could not be read.
        cardinalities: dict of role -> cardinality, when it differs from the
            number of nodes.
        without_roles: roles left out of the service.
    """
    oneke_service = import_service_module(ONEKE_SERVICE_MODULE)
    cardinalities = cardinalities or {}
    roles = []
    vm_id = 10
    for role_name, count in (
        ("vnf", vnf),
        ("master", master),
        ("worker", worker),
        ("storage", storage),
    ):
        if role_name in without_roles:
            continue
        nodes = []
        for index in range(count):
            node_name = f"{role_name}_{index}"
            addresses = [PRIVATE_ADDRESS]
            if node_name in public_nodes:
                addresses.append(PUBLIC_ADDRESS)
            unread = node_name in unread_nodes
            nodes.append(
                oneke_service.Node(
                    id=str(vm_id),
                    name=f"{node_name}_(service_{service_id})",
                    nics=(
                        []
                        if unread
                        else [
                            oneke_service.NIC(
                                network="private" if index == 0 else "public",
                                addresses=[address],
                                public_addresses=(
                                    [address] if address == PUBLIC_ADDRESS else []
                                ),
                            )
                            for address in addresses
                        ]
                    ),
                    nics_read=not unread,
                )
            )
            vm_id += 1
        roles.append(
            oneke_service.Role(
                name=role_name,
                state=STATE_RUNNING,
                cardinality=cardinalities.get(role_name, count),
                nodes=nodes,
            )
        )
    return oneke_service.Service(
        id=service_id,
        name=name,
        uid="0",
        gid="0",
        uname="oneadmin",
        gname="oneadmin",
        state=state,
        permissions=make_permissions(permissions),
        roles=roles,
    )


def make_permissions(bits=OWNER_ONLY):
    oneke_service = import_service_module(ONEKE_SERVICE_MODULE)
    fields = list(oneke_service.Permissions.model_fields)
    return oneke_service.Permissions(
        **{field: bit == "1" for field, bit in zip(fields, bits)}
    )


def make_oneke_client(services, audit_config=None):
    oneke_client = mock.MagicMock()
    oneke_client.services = services
    oneke_client.audit_config = audit_config or {}
    return oneke_client
