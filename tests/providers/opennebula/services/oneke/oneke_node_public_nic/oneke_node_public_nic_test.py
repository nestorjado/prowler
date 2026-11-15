from tests.providers.opennebula.opennebula_fixtures import run_check
from tests.providers.opennebula.services.oneke.conftest import (
    PRIVATE_ADDRESS,
    PUBLIC_ADDRESS,
    SERVICE_NAME,
    make_oneke_client,
    make_service,
)

MODULE = (
    "prowler.providers.opennebula.services.oneke."
    "oneke_node_public_nic.oneke_node_public_nic"
)
CLASS = "oneke_node_public_nic"
CLIENT = "oneke_client"


def run_with_services(services):
    return run_check(MODULE, CLASS, CLIENT, make_oneke_client(services))


def by_node(result):
    return {finding.resource_name: finding for finding in result}


class TestOneKENodePublicNic:
    def test_no_services(self):
        result = run_with_services([])

        assert len(result) == 0

    # One finding per node of the cluster that is not a vnf node
    def test_nodes_with_private_addresses_pass(self):
        result = run_with_services([make_service(vnf=1, master=1, worker=2)])

        assert len(result) == 3
        assert all(finding.status == "PASS" for finding in result)
        findings = by_node(result)
        assert sorted(findings) == [
            "master_0_(service_5)",
            "worker_0_(service_5)",
            "worker_1_(service_5)",
        ]
        master = findings["master_0_(service_5)"]
        assert master.resource_id == "11"
        assert "master" in master.status_extended
        assert SERVICE_NAME in master.status_extended

    def test_master_with_public_address_fail(self):
        result = run_with_services(
            [make_service(master=1, worker=1, public_nodes=("master_0",))]
        )

        findings = by_node(result)
        master = findings["master_0_(service_5)"]
        assert master.status == "FAIL"
        assert PUBLIC_ADDRESS in master.status_extended
        assert "master" in master.status_extended
        assert SERVICE_NAME in master.status_extended
        assert PRIVATE_ADDRESS not in master.status_extended
        assert findings["worker_0_(service_5)"].status == "PASS"

    def test_worker_with_public_address_fail(self):
        result = run_with_services(
            [make_service(master=1, worker=2, public_nodes=("worker_1",))]
        )

        findings = by_node(result)
        assert findings["worker_1_(service_5)"].status == "FAIL"
        assert findings["worker_0_(service_5)"].status == "PASS"
        assert findings["master_0_(service_5)"].status == "PASS"

    def test_storage_with_public_address_fail(self):
        result = run_with_services(
            [make_service(storage=1, public_nodes=("storage_0",))]
        )

        assert by_node(result)["storage_0_(service_5)"].status == "FAIL"

    # The vnf nodes are the entry point of the cluster: OneKE gives them the
    # interface on the public network on purpose.
    def test_vnf_nodes_are_not_evaluated(self):
        result = run_with_services(
            [make_service(vnf=2, master=1, worker=1, public_nodes=("vnf_0", "vnf_1"))]
        )

        assert len(result) == 2
        assert all(finding.status == "PASS" for finding in result)
        assert not any("vnf" in finding.resource_name for finding in result)

    def test_node_that_could_not_be_read_manual(self):
        result = run_with_services(
            [make_service(master=1, worker=1, unread_nodes=("worker_0",))]
        )

        findings = by_node(result)
        worker = findings["worker_0_(service_5)"]
        assert worker.status == "MANUAL"
        assert "could not be read" in worker.status_extended
        assert findings["master_0_(service_5)"].status == "PASS"

    def test_resource_is_the_node(self):
        result = run_with_services(
            [make_service(master=1, worker=0, public_nodes=("master_0",))]
        )

        assert len(result) == 1
        assert result[0].resource["id"] == "11"
        assert result[0].resource["name"] == "master_0_(service_5)"
        assert result[0].resource["nics_read"] is True

    def test_several_services(self):
        result = run_with_services(
            [
                make_service(master=1, worker=1, service_id="5"),
                make_service(
                    master=1,
                    worker=1,
                    service_id="6",
                    name="staging",
                    public_nodes=("worker_0",),
                ),
            ]
        )

        assert len(result) == 4
        failed = [finding for finding in result if finding.status == "FAIL"]
        assert len(failed) == 1
        assert failed[0].resource_name == "worker_0_(service_6)"
        assert "staging" in failed[0].status_extended
