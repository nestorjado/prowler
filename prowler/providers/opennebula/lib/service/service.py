from typing import Annotated, Any

from pydantic import BeforeValidator, ValidationError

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


class OpennebulaService:
    def __init__(self, provider: OpennebulaProvider):
        self.provider = provider
        self.client = provider.session.client
        self.identity = provider.identity
        self.audit_config = provider.audit_config
        self.output_options = provider.output_options
        self.mutelist = provider.mutelist
