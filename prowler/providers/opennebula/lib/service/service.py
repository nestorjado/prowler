from typing import Annotated, Any
from urllib.parse import urlsplit

from pydantic import BaseModel, BeforeValidator, ValidationError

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
