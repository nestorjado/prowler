import json
import logging

from tests.providers.opennebula.opennebula_fixtures import leaked_fragments
from tests.providers.opennebula.services.oneke.conftest import (
    PRIVATE_ADDRESS,
    PUBLIC_ADDRESS,
    SERVICE_NAME,
    STATE_RUNNING,
    STATE_WARNING,
    USER_INPUT_SECRET,
    body_role,
    document_xml,
    make_oneke_service,
    make_permissions,
    nic_xml,
    service_body,
    vm_xml,
)


class TestOneKEService:
    def test_no_documents(self):
        oneke_service, _ = make_oneke_service([])

        assert oneke_service.services == []

    # Read-only (RS-01): the services are read as documents of type 100,
    # of every owner and without pagination.
    def test_services_are_read_as_documents(self):
        _, client = make_oneke_service([document_xml()])

        client.documentpool.info.assert_called_once_with(-2, -1, -1, 100)

    def test_get_services(self):
        oneke_service, _ = make_oneke_service(
            [document_xml(service_body(master=(11, 12, 13), vnf=(10, 14)))]
        )

        assert len(oneke_service.services) == 1
        service = oneke_service.services[0]
        # The API binding returns the IDs as numbers
        assert service.id == "5"
        assert service.name == SERVICE_NAME
        assert service.uid == "0"
        assert service.gid == "0"
        assert service.uname == "oneadmin"
        assert service.gname == "oneadmin"
        assert service.state == STATE_RUNNING
        assert service.state_name == "RUNNING"
        assert [role.name for role in service.roles] == [
            "vnf",
            "master",
            "worker",
            "storage",
        ]
        assert service.role("master").cardinality == 3
        assert [node.id for node in service.role("master").nodes] == ["11", "12", "13"]
        assert service.role("master").nodes[0].name == "master_0_(service_5)"
        assert service.role("vnf").cardinality == 2
        assert service.role("storage").cardinality == 0
        assert service.role("storage").nodes == []
        assert service.role("etcd") is None

    def test_service_state(self):
        oneke_service, _ = make_oneke_service(
            [document_xml(service_body(state=STATE_WARNING))]
        )

        assert oneke_service.services[0].state == STATE_WARNING
        assert oneke_service.services[0].state_name == "WARNING"

    def test_service_without_state(self):
        body = service_body()
        del body["state"]

        oneke_service, _ = make_oneke_service([document_xml(body)])

        assert oneke_service.services[0].state is None
        assert oneke_service.services[0].state_name == "UNKNOWN"

    def test_permissions(self):
        oneke_service, _ = make_oneke_service(
            [document_xml(permissions="110100100")]
        )

        permissions = oneke_service.services[0].permissions
        assert permissions == make_permissions("110100100")
        assert permissions.owner_u and permissions.owner_m and not permissions.owner_a
        assert permissions.group_u and not permissions.group_m
        assert permissions.other_u and not permissions.other_m
        assert permissions.as_text() == "um- u-- u--"

    # A OneFlow service that is not a OneKE cluster is not evaluated
    def test_other_oneflow_services_are_skipped(self):
        other_service = service_body(
            name="Web application",
            roles=[body_role("Frontend", [20]), body_role("Database", [21])],
        )

        oneke_service, _ = make_oneke_service(
            [
                document_xml(other_service, document_id=4, name="Web application"),
                document_xml(),
            ]
        )

        assert [service.id for service in oneke_service.services] == ["5"]

    def test_oneke_service_is_recognized_by_its_roles_not_by_its_name(self):
        oneke_service, _ = make_oneke_service(
            [document_xml(service_body(name="production"), name="production")]
        )

        assert [service.name for service in oneke_service.services] == ["production"]

    def test_role_names_are_compared_without_case(self):
        body = service_body(
            roles=[
                body_role("VNF", [10]),
                body_role("Master", [11]),
                body_role("Worker", [12]),
            ]
        )

        oneke_service, _ = make_oneke_service([document_xml(body)])

        assert len(oneke_service.services) == 1
        assert oneke_service.services[0].role("master").name == "Master"

    def test_node_nics(self):
        oneke_service, client = make_oneke_service(
            [document_xml()],
            {
                10: vm_xml(
                    10,
                    nic_xml(PRIVATE_ADDRESS) + nic_xml(PUBLIC_ADDRESS, "public"),
                ),
                11: vm_xml(11, nic_xml(PRIVATE_ADDRESS)),
            },
        )

        service = oneke_service.services[0]
        vnf_node = service.role("vnf").nodes[0]
        assert vnf_node.nics_read
        assert [nic.network for nic in vnf_node.nics] == ["private", "public"]
        assert vnf_node.nics[0].public_addresses == []
        assert vnf_node.nics[1].addresses == [PUBLIC_ADDRESS]
        assert vnf_node.nics[1].public_addresses == [PUBLIC_ADDRESS]
        # A VM with a single NIC: the binding returns a dict, not a list
        master_node = service.role("master").nodes[0]
        assert master_node.nics_read
        assert len(master_node.nics) == 1
        assert master_node.nics[0].addresses == [PRIVATE_ADDRESS]
        # One call per node, with the ID as a number
        assert sorted(call.args[0] for call in client.vm.info.call_args_list) == [
            10,
            11,
            12,
        ]

    def test_node_nic_alias_and_ipv6(self):
        oneke_service, _ = make_oneke_service(
            [document_xml()],
            {
                11: vm_xml(
                    11,
                    nic_xml(PRIVATE_ADDRESS)
                    + nic_xml(PUBLIC_ADDRESS, "public", tag="NIC_ALIAS")
                    + nic_xml("2a00:1450:4003:80f::200e", "v6", attribute="IP6_GLOBAL")
                    + nic_xml("fd00::11", "v6", attribute="IP6_ULA"),
                )
            },
        )

        nics = oneke_service.services[0].role("master").nodes[0].nics
        assert [nic.public_addresses for nic in nics] == [
            [],
            # The IPv6 interfaces come first: they are NIC, the alias comes last
            ["2a00:1450:4003:80f::200e"],
            [],
            [PUBLIC_ADDRESS],
        ]

    def test_addresses_that_are_not_public(self):
        not_public = ["10.1.2.3", "172.16.0.1", "192.168.1.1", "127.0.0.1"]
        not_public += ["169.254.1.1", "100.64.0.1", "fe80::1", "not-an-address"]
        nics_xml = "".join(nic_xml(address) for address in not_public)

        oneke_service, _ = make_oneke_service([document_xml()], {11: vm_xml(11, nics_xml)})

        nics = oneke_service.services[0].role("master").nodes[0].nics
        assert len(nics) == len(not_public)
        assert all(nic.public_addresses == [] for nic in nics)

    def test_vm_that_cannot_be_read(self, caplog):
        with caplog.at_level(logging.ERROR):
            oneke_service, _ = make_oneke_service([document_xml()], {11: None})

        service = oneke_service.services[0]
        assert not service.role("master").nodes[0].nics_read
        assert service.role("master").nodes[0].nics == []
        # The other nodes are still read
        assert service.role("worker").nodes[0].nics_read
        assert "VM 11" in caplog.text

    def test_document_pool_error(self, caplog):
        with caplog.at_level(logging.ERROR):
            oneke_service, _ = make_oneke_service(
                [], pool_error=RuntimeError(f"denied for {USER_INPUT_SECRET}")
            )

        assert oneke_service.services == []
        assert "RuntimeError" in caplog.text
        assert leaked_fragments(caplog.text, [USER_INPUT_SECRET]) == []

    # One document that cannot be read must not hide the others
    def test_broken_document_does_not_hide_the_others(self, caplog):
        with caplog.at_level(logging.ERROR):
            oneke_service, _ = make_oneke_service(
                [
                    document_xml(document_id=4, raw_body="{not json"),
                    document_xml(),
                ]
            )

        assert [service.id for service in oneke_service.services] == ["5"]
        assert "service 4" in caplog.text

    def test_document_without_body_is_skipped(self):
        oneke_service, _ = make_oneke_service(
            [document_xml(document_id=4, raw_body="[]"), document_xml()]
        )

        assert [service.id for service in oneke_service.services] == ["5"]

    # H009: the body holds the values that the user gave to the service
    def test_service_does_not_keep_the_user_inputs(self):
        oneke_service, _ = make_oneke_service([document_xml()])

        service = oneke_service.services[0]
        serialized = json.dumps(service.dict()) + repr(service) + str(service)
        assert leaked_fragments(serialized, [USER_INPUT_SECRET]) == []
