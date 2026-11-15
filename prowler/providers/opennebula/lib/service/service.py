import ipaddress
from typing import Annotated, Any
from urllib.parse import urlsplit

from pydantic import BaseModel, BeforeValidator, ValidationError

from prowler.lib.logger import logger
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


class OpennebulaService:
    def __init__(self, provider: OpennebulaProvider):
        self.provider = provider
        self.installation = installation_from_endpoint(provider.session.endpoint)
        self.client = provider.session.client
        self.identity = provider.identity
        self.audit_config = provider.audit_config
        self.output_options = provider.output_options
        self.mutelist = provider.mutelist
