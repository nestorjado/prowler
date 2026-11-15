import ipaddress
import json

from pydantic import BaseModel

from prowler.lib.logger import logger
from prowler.providers.opennebula.lib.service.service import (
    ApiText,
    OpennebulaService,
    describe_error,
)

# OneFlow keeps its services in OpenNebula as documents. Type of the
# documents that hold a service (the service templates use another type).
ONEFLOW_SERVICE_DOCUMENT_TYPE = 100

# States of a OneFlow service, as listed in "OneFlow Services Management" of
# the OpenNebula 7.2 documentation.
SERVICE_STATES = {
    0: "PENDING",
    1: "DEPLOYING",
    2: "RUNNING",
    3: "UNDEPLOYING",
    4: "WARNING",
    5: "DONE",
    6: "FAILED_UNDEPLOYING",
    7: "FAILED_DEPLOYING",
    8: "SCALING",
    9: "FAILED_SCALING",
    10: "COOLDOWN",
    11: "DEPLOYING_NETS",
    12: "UNDEPLOYING_NETS",
    13: "FAILED_DEPLOYING_NETS",
    14: "FAILED_UNDEPLOYING_NETS",
    15: "HOLD",
}

# Roles of the OneKE service (OneKE documentation, one-apps wiki)
ROLE_VNF = "vnf"
ROLE_MASTER = "master"
ROLE_WORKER = "worker"
ROLE_STORAGE = "storage"
# A OneFlow service is taken as a OneKE cluster when it has these roles
ONEKE_REQUIRED_ROLES = frozenset({ROLE_VNF, ROLE_MASTER, ROLE_WORKER})

# Attributes of a NIC that hold one of its addresses
NIC_ADDRESS_ATTRIBUTES = ("IP", "IP6", "IP6_GLOBAL", "IP6_ULA")


class OneKEService(OpennebulaService):
    """OneKE clusters, read from the layer of OpenNebula.

    A OneKE cluster is a OneFlow service. The services are read as documents
    through the XML-RPC API of OpenNebula (the same API as the rest of the
    provider), not through the REST API of OneFlow. Nothing inside Kubernetes
    is evaluated here: that is the job of the Kubernetes provider.
    """

    def __init__(self, provider):
        super().__init__(provider)
        self.services: list[Service] = []
        self.__get_services__()
        self.__get_node_nics__()

    def __get_services__(self):
        """Read the OneFlow services and keep the ones that are OneKE clusters."""
        try:
            # All the documents of the type, of any owner, without pagination
            document_pool = self.client.documentpool.info(
                -2, -1, -1, ONEFLOW_SERVICE_DOCUMENT_TYPE
            )
            documents = getattr(document_pool, "DOCUMENT", None) or []
        except Exception as error:
            logger.error(f"Error retrieving OneFlow services: {describe_error(error)}")
            return

        for document in documents:
            # One document that cannot be read must not hide the others
            try:
                service = self.__service_from_document__(document)
                if service is not None and is_oneke_service(service):
                    self.services.append(service)
            except Exception as error:
                logger.error(
                    f"Error reading OneFlow service {getattr(document, 'ID', '?')}: "
                    f"{describe_error(error)}"
                )

    @staticmethod
    def __service_from_document__(document):
        """Build a Service from a document of the API.

        Only the fields that the checks need are taken from the body: it also
        holds the values that the user gave when the service was created,
        which may be secrets.
        """
        template = getattr(document.TEMPLATE, "_attributes", document.TEMPLATE)
        body = template.get("BODY") if isinstance(template, dict) else None
        if isinstance(body, str):
            body = json.loads(body)
        if not isinstance(body, dict):
            return None

        roles = []
        for role in body.get("roles") or []:
            nodes = []
            for node in role.get("nodes") or []:
                vm_info = (node.get("vm_info") or {}).get("VM") or {}
                vm_id = node.get("deploy_id", vm_info.get("ID"))
                if vm_id is None:
                    continue
                nodes.append(Node(id=vm_id, name=vm_info.get("NAME") or str(vm_id)))
            roles.append(
                Role(
                    name=role.get("name") or "",
                    state=int_or_none(role.get("state")),
                    cardinality=int_or_none(role.get("cardinality")),
                    nodes=nodes,
                )
            )

        permissions = document.PERMISSIONS
        return Service(
            id=document.ID,
            name=document.NAME,
            uid=document.UID,
            gid=document.GID,
            uname=document.UNAME,
            gname=document.GNAME,
            state=int_or_none(body.get("state")),
            permissions=Permissions(
                **{
                    field: bool(int(getattr(permissions, field.upper())))
                    for field in Permissions.model_fields
                }
            ),
            roles=roles,
        )

    def __get_node_nics__(self):
        """Read the network interfaces of the VMs of every OneKE cluster."""
        for service in self.services:
            for role in service.roles:
                for node in role.nodes:
                    try:
                        vm = self.client.vm.info(int(node.id))
                        template = getattr(vm.TEMPLATE, "_attributes", vm.TEMPLATE)
                        nics = []
                        for attribute in ("NIC", "NIC_ALIAS"):
                            entries = template.get(attribute) or []
                            # A single NIC is returned as a dict, not as a list
                            if isinstance(entries, dict):
                                entries = [entries]
                            nics.extend(nic_from_template(entry) for entry in entries)
                        node.nics = nics
                        node.nics_read = True
                    except Exception as error:
                        logger.error(
                            f"Error reading VM {node.id} of OneKE service {service.id}: "
                            f"{describe_error(error)}"
                        )


def int_or_none(value):
    """A value of the service body as int, or None when it cannot be read."""
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def is_oneke_service(service) -> bool:
    """Tell if a OneFlow service is a OneKE cluster, by the names of its roles."""
    role_names = {role.name.lower() for role in service.roles}
    return ONEKE_REQUIRED_ROLES <= role_names


def is_public_address(address) -> bool:
    """Tell if an address can be reached from the Internet (globally routable)."""
    try:
        return ipaddress.ip_address(str(address).strip()).is_global
    except ValueError:
        return False


def nic_from_template(nic: dict):
    """Build a NIC from a NIC (or NIC_ALIAS) section of a VM template."""
    addresses = [
        str(nic[attribute])
        for attribute in NIC_ADDRESS_ATTRIBUTES
        if nic.get(attribute)
    ]
    return NIC(
        network=nic.get("NETWORK"),
        addresses=addresses,
        public_addresses=[
            address for address in addresses if is_public_address(address)
        ],
    )


class NIC(BaseModel):
    network: str | None = None
    addresses: list[str] = []
    public_addresses: list[str] = []


class Node(BaseModel):
    """A VM of a role of a service."""

    # ID and name of the VM
    id: ApiText
    name: str
    nics: list[NIC] = []
    # False when the VM could not be read: its interfaces are unknown
    nics_read: bool = False


class Role(BaseModel):
    name: str
    state: int | None = None
    cardinality: int | None = None
    nodes: list[Node] = []


class Permissions(BaseModel):
    """Permission bits of the document: use, manage and admin."""

    owner_u: bool
    owner_m: bool
    owner_a: bool
    group_u: bool
    group_m: bool
    group_a: bool
    other_u: bool
    other_m: bool
    other_a: bool

    def as_text(self) -> str:
        """The permissions as the OpenNebula tools show them (e.g. um- u-- ---)."""
        return " ".join(
            "".join(
                letter if getattr(self, f"{who}_{letter}") else "-" for letter in "uma"
            )
            for who in ("owner", "group", "other")
        )


class Service(BaseModel):
    """A OneKE cluster: a OneFlow service."""

    # The API binding returns the IDs as numbers
    id: ApiText
    name: str
    uid: ApiText
    gid: ApiText
    uname: str
    gname: str
    state: int | None = None
    permissions: Permissions
    roles: list[Role] = []

    @property
    def state_name(self) -> str:
        return SERVICE_STATES.get(self.state, "UNKNOWN")

    def role(self, name: str):
        """The role with that name, or None."""
        for role in self.roles:
            if role.name.lower() == name:
                return role
        return None
