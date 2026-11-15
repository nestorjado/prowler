import ipaddress
from typing import Annotated, Any
from urllib.parse import urlsplit

from pydantic import BaseModel, BeforeValidator, ValidationError

from prowler.lib.logger import logger
from prowler.providers.opennebula.models import Check_Report_OpenNebula
from prowler.providers.opennebula.opennebula_provider import OpennebulaProvider


def _number_to_text(value: Any) -> Any:
    """Turn a number returned by the API into text; leave anything else as is."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return str(value)
    return value


# Text field of a service model that the API may return as a number (IDs,
# states...). Pydantic 2 does not convert numbers to text by itself, and the
# validation error would leave the service without resources.
ApiText = Annotated[str, BeforeValidator(_number_to_text)]


def is_public_address(address: Any) -> bool:
    """Tell if an address can be reached from the Internet.

    An address is public when it is globally routable, in IPv4 and in IPv6.
    Private, loopback, link-local, shared (carrier-grade NAT) and reserved
    addresses are not public, and neither is a text that is not an address.
    """
    try:
        return ipaddress.ip_address(str(address).strip()).is_global
    except ValueError:
        return False


def network_has_public_address(network: Any) -> bool:
    """Tell if a network (an address block) holds any public address.

    The block is not walked address by address, so the cost does not depend
    on its size. A block that lies inside one of the ranges that are not
    globally routable has no public address; a block with a public first or
    last address has one; any other block is split in two halves.
    """
    block = (
        network
        if isinstance(network, (ipaddress.IPv4Network, ipaddress.IPv6Network))
        else ipaddress.ip_network(str(network).strip(), strict=False)
    )
    if not block.is_global:
        # The whole block is inside a range that is not globally routable
        return False
    if block.network_address.is_global or block.broadcast_address.is_global:
        return True
    if block.prefixlen == block.max_prefixlen:
        return False
    return any(network_has_public_address(half) for half in block.subnets())


def range_has_public_address(first_address: Any, size: Any) -> bool:
    """Tell if a range of ``size`` addresses from ``first_address`` holds any
    public address, without walking the range address by address.

    Raises ValueError when the address or the size cannot be read.
    """
    first = ipaddress.ip_address(str(first_address).strip())
    size = int(size)
    if size <= 0:
        return False
    # A range cannot go beyond the last address of its family
    last_number = min(int(first) + size - 1, 2**first.max_prefixlen - 1)
    last = type(first)(last_number)
    return any(
        network_has_public_address(block)
        for block in ipaddress.summarize_address_range(first, last)
    )


def describe_error(error: Exception) -> str:
    """Describe an error for the log without any value of the resource.

    The text of an exception may quote the data that caused it: a pydantic
    validation error includes the value received, which can be a password
    hash or a CONTEXT with secrets. Only the type of the error is given and,
    for validation errors, the names of the fields that failed.
    """
    if isinstance(error, ValidationError):
        fields = sorted(
            {".".join(str(part) for part in detail["loc"]) for detail in error.errors()}
        )
        return f"{type(error).__name__} in field(s): {', '.join(fields)}"
    return type(error).__name__


def config_number(
    audit_config: Any,
    key: str,
    default: float,
    minimum: float = None,
    maximum: float = None,
    integer: bool = False,
) -> float:
    """Read a numeric setting of the "opennebula" section of the config file.

    The default is returned when the key is missing. It is also returned,
    with a warning, when the value is not a number or is out of range: a
    mistake in the configuration file must not change the result of a check
    silently nor make it fail.
    """
    if not isinstance(audit_config, dict) or key not in audit_config:
        return default
    value = audit_config[key]
    valid = isinstance(value, (int, float)) and not isinstance(value, bool)
    if valid and integer:
        valid = float(value).is_integer()
    if valid and minimum is not None:
        valid = value >= minimum
    if valid and maximum is not None:
        valid = value <= maximum
    if not valid:
        logger.warning(
            f"Invalid value for opennebula.{key} in the configuration file; "
            f"using the default ({default})."
        )
        return default
    return int(value) if integer else value


class Installation(BaseModel):
    """The OpenNebula installation as a whole.

    Resource of the findings of the checks that evaluate the installation and
    not one of its resources (for example, the authentication drivers in use).
    """

    id: str
    name: str


def installation_from_endpoint(endpoint: Any) -> Installation:
    """Build the installation resource from the endpoint of the API.

    The ID is the endpoint and the name is its host. Credentials embedded in
    the URL (user:password@host) are never kept.
    """
    endpoint = str(endpoint or "")
    try:
        parts = urlsplit(endpoint)
        host = parts.hostname or ""
        port = f":{parts.port}" if parts.port else ""
    except ValueError:
        host, port = "", ""
    if not host:
        return Installation(id="opennebula", name="opennebula")
    scheme = f"{parts.scheme}://" if parts.scheme else ""
    return Installation(id=f"{scheme}{host}{port}{parts.path}", name=host)


# Unread items named in the finding that reports them; the rest are counted
MAX_UNREAD_ITEMS_IN_FINDING = 5


def unread_findings(metadata: str, client: Any) -> list:
    """Findings that report what the service of a check could not read.

    A service that fails to read its resources leaves its checks without
    anything to evaluate, and a scan without findings looks clean. Every
    check starts its list of findings with this one: a MANUAL finding on the
    installation that says what could not be read. The list is empty when
    the service read everything.
    """
    unread = getattr(client, "unread", None)
    if not isinstance(unread, list) or not unread:
        return []
    report = Check_Report_OpenNebula(metadata=metadata, resource=client.installation)
    report.status = "MANUAL"
    named = "; ".join(unread[:MAX_UNREAD_ITEMS_IN_FINDING])
    if len(unread) > MAX_UNREAD_ITEMS_IN_FINDING:
        named += f"; and {len(unread) - MAX_UNREAD_ITEMS_IN_FINDING} more"
    report.status_extended = (
        f"{len(unread)} item(s) could not be read from OpenNebula, so the result "
        f"of this check is incomplete: {named}. Review the permissions of the "
        "user of the scan and the log."
    )
    return [report]


class OpennebulaService:
    def __init__(self, provider: OpennebulaProvider):
        self.provider = provider
        # What the service could not read: each entry names an item and the
        # type of the error, never a value of the item.
        self.unread: list[str] = []
        self.installation = installation_from_endpoint(provider.session.endpoint)
        self.client = provider.session.client
        self.identity = provider.identity
        self.audit_config = provider.audit_config
        self.output_options = provider.output_options
        self.mutelist = provider.mutelist

    def record_unread(self, item: str, error: Exception):
        """Record, and log, that an item could not be read.

        Only the type of the error is kept (and the names of the fields for
        a validation error): the text of an error may quote secret values.
        """
        description = describe_error(error)
        self.unread.append(f"{item} ({description})")
        logger.error(f"Error reading {item}: {description}")
