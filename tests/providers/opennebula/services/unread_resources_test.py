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

# Recognizable test secret, so a fragment cannot appear by coincidence.
SECRET = "Lq5Vz2Xc8Bn4Mk7W"


def broken(api_object, attribute):
    """A resource of the API with an attribute that the model cannot accept."""
    setattr(api_object, attribute, None)
    return api_object


class TestServicesRecordWhatCouldNotBeRead:
    """One resource that cannot be read must not hide the ones after it."""

    def test_acc_pool_error(self, caplog):
        with caplog.at_level(logging.ERROR):
            acc_service = make_acc_service(pool_users=[], users_info={}, pool_error=RuntimeError("denied"))

        assert acc_service.users == []
        assert len(acc_service.unread) == 1
        assert "users" in acc_service.unread[0]

    def test_acc_broken_user(self):
        acc_service = make_acc_service(
            pool_users=[
                make_api_user(user_id="2", name="alice"),
                broken(make_api_user(user_id="3", name="bob"), "NAME"),
                make_api_user(user_id="4", name="carol"),
            ],
            users_info={2: make_api_user_info(), 4: make_api_user_info()},
        )

        assert [user.name for user in acc_service.users] == ["alice", "carol"]
        assert len(acc_service.unread) == 1
        assert "user 3" in acc_service.unread[0]
        assert "ValidationError" in acc_service.unread[0]

    def test_host_pool_error(self):
        host_service = make_host_service([], pool_error=RuntimeError("denied"))

        assert host_service.hosts == []
        assert len(host_service.unread) == 1
        assert "hosts" in host_service.unread[0]

    def test_host_broken_host(self):
        hosts = parse_api_xml(
            f"<HOST_POOL>{host_xml(0, 'node1')}{host_xml(1, 'node2')}"
            f"{host_xml(2, 'node3')}</HOST_POOL>"
        ).HOST
        broken(hosts[1], "IM_MAD")

        host_service = make_host_service(hosts)

        assert [host.name for host in host_service.hosts] == ["node1", "node3"]
        assert len(host_service.unread) == 1
        assert "host 1" in host_service.unread[0]

    def test_network_pool_error(self):
        network_service = make_network_service([], pool_error=RuntimeError("denied"))

        assert network_service.vnets == []
        assert len(network_service.unread) == 1
        assert "virtual networks" in network_service.unread[0]

    def test_network_broken_vnet(self):
        vnets = parse_api_xml(
            "<VNET_POOL>"
            + vnet_xml(ipv4_range_xml("10.0.0.1", 5), vnet_id=1, name="a")
            + vnet_xml(ipv4_range_xml("not-an-address", 5), vnet_id=2, name="b")
            + vnet_xml(ipv4_range_xml("10.0.2.1", 5), vnet_id=3, name="c")
            + "</VNET_POOL>"
        ).VNET

        network_service = make_network_service(vnets)

        assert [vnet.name for vnet in network_service.vnets] == ["a", "c"]
        assert len(network_service.unread) == 1
        assert "virtual network 2" in network_service.unread[0]

    def test_template_pool_error(self):
        template_service = make_template_service([], pool_error=RuntimeError("denied"))

        assert template_service.templates == []
        assert len(template_service.unread) == 1
        assert "templates" in template_service.unread[0]

    def test_template_broken_template(self):
        template_service = make_template_service(
            [
                make_api_template({"CONTEXT": {}}, template_id="1", name="a"),
                make_api_template({"CONTEXT": SECRET}, template_id="2", name="b"),
                make_api_template({"CONTEXT": {}}, template_id="3", name="c"),
            ]
        )

        assert [template.name for template in template_service.templates] == ["a", "c"]
        assert len(template_service.unread) == 1
        assert "template 2" in template_service.unread[0]
        # H009: what is recorded goes to the report
        assert leaked_fragments(template_service.unread[0], [SECRET]) == []

    def test_vm_pool_error(self):
        vm_service = make_vm_service([], pool_error=RuntimeError("denied"))

        assert vm_service.vms == []
        assert len(vm_service.unread) == 1
        assert "VMs" in vm_service.unread[0]

    # A VM that disappears between the list and its own request
    def test_vm_that_cannot_be_read(self):
        vms = {
            "1": make_api_vm({"CONTEXT": {}}, vm_id="1", name="a"),
            "3": make_api_vm({"CONTEXT": {}}, vm_id="3", name="c"),
        }
        listed = [vms["1"], SimpleNamespace(ID="2"), vms["3"]]
        vm_service = make_vm_service(listed, vms_by_id=vms)

        assert [vm.name for vm in vm_service.vms] == ["a", "c"]
        assert len(vm_service.unread) == 1
        assert "VM 2" in vm_service.unread[0]

    def test_vm_broken_vm(self):
        vm_service = make_vm_service(
            [
                make_api_vm({"CONTEXT": {}}, vm_id="1", name="a"),
                make_api_vm({"CONTEXT": SECRET}, vm_id="2", name="b"),
                make_api_vm({"CONTEXT": {}}, vm_id="3", name="c"),
            ]
        )

        assert [vm.name for vm in vm_service.vms] == ["a", "c"]
        assert len(vm_service.unread) == 1
        assert "VM 2" in vm_service.unread[0]
        assert leaked_fragments(vm_service.unread[0], [SECRET]) == []

    def test_oneke_pool_error(self):
        oneke_service, _ = make_oneke_service([], pool_error=RuntimeError("denied"))

        assert oneke_service.services == []
        assert len(oneke_service.unread) == 1
        assert "OneFlow services" in oneke_service.unread[0]

    def test_oneke_broken_document(self):
        oneke_service, _ = make_oneke_service(
            [document_xml(document_id=4, raw_body="{not json"), document_xml()]
        )

        assert [service.id for service in oneke_service.services] == ["5"]
        assert len(oneke_service.unread) == 1
        assert "OneFlow service 4" in oneke_service.unread[0]

    def test_nothing_recorded_when_everything_is_read(self):
        oneke_service, _ = make_oneke_service([document_xml()])
        host_service = make_host_service(
            parse_api_xml(f"<HOST_POOL>{host_xml()}</HOST_POOL>").HOST
        )

        assert oneke_service.unread == []
        assert host_service.unread == []
