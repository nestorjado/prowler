from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional
from pyone import OneServer
from prowler.lib.check.models import Check_Report
from prowler.providers.common.models import ProviderOutputOptions
from prowler.config.config import output_file_timestamp

@dataclass
class OpennebulaSession:
    """Class to hold the Opennebula session information"""
    client: OneServer
    endpoint: str
    username: str
    # Secret: kept out of repr() so it cannot end up in a log
    auth_token: str = field(repr=False)

@dataclass
class OpennebulaIdentity:
    """Class to hold the Opennebula identity information"""
    user_id: str
    user_name: str
    group_id: str
    group_name: str
    # IDs of the primary and secondary groups. None when they are not known.
    group_ids: Optional[List[int]] = None


class OpennebulaOutputOptions(ProviderOutputOptions):
    def __init__(self, arguments, bulk_checks_metadata, identity):
        # First call ProviderOutputOptions init
        super().__init__(arguments, bulk_checks_metadata)
        if (
            not hasattr(arguments, "output_filename")
            or arguments.output_filename is None
        ):
            self.output_filename = f"prowler-output-{identity.user_name}-{output_file_timestamp}"
        else:
            self.output_filename = arguments.output_filename

class Check_Report_OpenNebula(Check_Report):
    """Contains the OpenNebula Check's finding information."""

    resource_name: str
    resource_id: str
    location: str

    def __init__(self, metadata: Dict, resource: Any) -> None:
        super().__init__(metadata, resource)
        self.resource_name = getattr(
            resource, "name", getattr(resource, "resource_name", "")
        )
        self.resource_id = getattr(resource, "id", getattr(resource, "resource_id", ""))
        self.location = getattr(resource, "location", "")
