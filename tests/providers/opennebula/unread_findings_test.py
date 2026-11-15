"""What a service could not read must be visible in the report.

A service that fails to read its resources leaves the checks without
anything to evaluate. Before, the scan looked clean and the only trace was a
line in the log.
"""

import logging
from types import SimpleNamespace
from unittest import mock

import pytest

from prowler.providers.opennebula.lib.service.service import (
    installation_from_endpoint,
)
from tests.providers.opennebula.opennebula_fixtures import (
    OPENNEBULA_ENDPOINT,
    leaked_fragments,
    parse_api_xml,
    run_check,
)
from tests.providers.opennebula.services.acc.conftest import (
    make_acc_service,
    make_api_user,
    make_api_user_info,
)
from tests.providers.opennebula.services.host.conftest import (
    host_xml,
    make_host_service,
)
from tests.providers.opennebula.services.network.conftest import (
    ipv4_range_xml,
    make_network_service,
    vnet_xml,
)
from tests.providers.opennebula.services.oneke.conftest import (
    document_xml,
    make_oneke_service,
)
from tests.providers.opennebula.services.template.conftest import (
    make_api_template,
    make_template_service,
)
from tests.providers.opennebula.services.vm.conftest import make_api_vm, make_vm_service

SERVICES = "prowler.providers.opennebula.services"
# Every check of the provider: module, class and name of its service client
CHECKS = [
    (f"{SERVICES}.acc.{check}.{check}", check, "acc_client")
    for check in (
        "acc_auth_methods",
        "acc_oneadmin_group",
        "acc_token_rotation",
        "acc_weak_credentials",
    )
]
CHECKS += [
    (f"{SERVICES}.host.{check}.{check}", check, "host_client")
    for check in ("host_is_offline", "host_is_overloaded")
]
CHECKS += [(f"{SERVICES}.network.network_public_ip.network_public_ip", "network_public_ip", "network_client")]
CHECKS += [
    (f"{SERVICES}.template.{check}.{check}", check, "template_client")
    for check in ("template_has_embedded_credentials", "template_image_outdated")
]
CHECKS += [(f"{SERVICES}.vm.vm_context_insecure.vm_context_insecure", "vm_context_insecure", "vm_client")]
CHECKS += [
    (f"{SERVICES}.oneke.{check}.{check}", check, "oneke_client")
    for check in (
        "oneke_service_not_running",
        "oneke_control_plane_not_ha",
        "oneke_node_public_nic",
        "oneke_service_permissions",
    )
]

def make_empty_client(unread):
    """A service client without resources, as after a failed read."""
    client = mock.MagicMock()
    for resources in ("users", "hosts", "vnets", "templates", "vms", "services"):
        setattr(client, resources, [])
    client.audit_config = {}
    client.unread = unread
    client.installation = installation_from_endpoint(OPENNEBULA_ENDPOINT)
    return client


class TestChecksReportWhatCouldNotBeRead:
    def test_the_provider_has_fourteen_checks(self):
        assert len(CHECKS) == 14

    @pytest.mark.parametrize("module, check, client_name", CHECKS)
    def test_service_that_could_not_read_gives_a_manual_finding(
        self, module, check, client_name
    ):
        client = make_empty_client(["the resources (OneAuthorizationException)"])

        result = run_check(module, check, client_name, client)

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert "could not be read" in result[0].status_extended
        assert "OneAuthorizationException" in result[0].status_extended
        # The finding is reported on the installation
        assert result[0].resource_id == OPENNEBULA_ENDPOINT
        assert result[0].resource_name == "opennebula.test"

    @pytest.mark.parametrize("module, check, client_name", CHECKS)
    def test_service_that_read_everything_adds_nothing(
        self, module, check, client_name
    ):
        result = run_check(module, check, client_name, make_empty_client([]))

        assert result == []

    def test_many_unread_resources_are_summarized(self):
        module, check, client_name = CHECKS[4]
        unread = [f"host {number} (ValidationError in field(s): name)" for number in range(30)]

        result = run_check(module, check, client_name, make_empty_client(unread))

        assert len(result) == 1
        assert "30" in result[0].status_extended
        assert "host 0 " in result[0].status_extended
        assert "host 29 " not in result[0].status_extended
