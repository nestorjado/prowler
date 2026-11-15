from tests.providers.opennebula.opennebula_fixtures import run_check
from tests.providers.opennebula.services.oneke.conftest import (
    SERVICE_NAME,
    make_oneke_client,
    make_service,
)

MODULE = (
    "prowler.providers.opennebula.services.oneke."
    "oneke_control_plane_not_ha.oneke_control_plane_not_ha"
)
CLASS = "oneke_control_plane_not_ha"
CLIENT = "oneke_client"


def run_with_services(services, audit_config=None):
    return run_check(MODULE, CLASS, CLIENT, make_oneke_client(services, audit_config))


class TestOneKEControlPlaneNotHA:
    def test_no_services(self):
        result = run_with_services([])

        assert len(result) == 0

    def test_three_masters_and_two_vnf_pass(self):
        result = run_with_services([make_service(master=3, vnf=2)])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert SERVICE_NAME in result[0].status_extended
        assert "3 master" in result[0].status_extended
        assert "2 vnf" in result[0].status_extended
        assert result[0].resource_name == SERVICE_NAME
        assert result[0].resource_id == "5"

    def test_more_nodes_than_the_minimum_pass(self):
        result = run_with_services([make_service(master=5, vnf=3)])

        assert result[0].status == "PASS"

    # The default deployment of OneKE: one node of each role
    def test_default_deployment_fail(self):
        result = run_with_services([make_service(master=1, vnf=1)])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "1 master" in result[0].status_extended
        assert "at least 3" in result[0].status_extended
        assert "1 vnf" in result[0].status_extended
        assert "at least 2" in result[0].status_extended

    def test_single_master_fail(self):
        result = run_with_services([make_service(master=1, vnf=2)])

        assert result[0].status == "FAIL"
        assert "1 master" in result[0].status_extended
        assert "vnf" not in result[0].status_extended

    def test_two_masters_fail(self):
        result = run_with_services([make_service(master=2, vnf=2)])

        assert result[0].status == "FAIL"

    def test_single_vnf_fail(self):
        result = run_with_services([make_service(master=3, vnf=1)])

        assert result[0].status == "FAIL"
        assert "1 vnf" in result[0].status_extended
        assert "master" not in result[0].status_extended

    # The cardinality is what OneFlow keeps deployed; while the service is
    # scaling the number of nodes may differ.
    def test_cardinality_is_used_and_not_the_number_of_nodes(self):
        result = run_with_services(
            [make_service(master=1, vnf=1, cardinalities={"master": 3, "vnf": 2})]
        )

        assert result[0].status == "PASS"

    def test_role_without_cardinality_counts_its_nodes(self):
        service = make_service(master=3, vnf=2)
        service.role("master").cardinality = None
        service.role("vnf").cardinality = None

        result = run_with_services([service])

        assert result[0].status == "PASS"

    def test_service_without_the_role_manual(self):
        service = make_service(master=3, vnf=2, without_roles=("vnf",))

        result = run_with_services([service])

        assert result[0].status == "MANUAL"
        assert "vnf" in result[0].status_extended

    # The minimums can be set in the configuration file
    def test_lower_minimums_from_config_pass(self):
        result = run_with_services(
            [make_service(master=1, vnf=1)],
            {"oneke_min_master_nodes": 1, "oneke_min_vnf_nodes": 1},
        )

        assert result[0].status == "PASS"

    def test_higher_minimums_from_config_fail(self):
        result = run_with_services(
            [make_service(master=3, vnf=2)],
            {"oneke_min_master_nodes": 5},
        )

        assert result[0].status == "FAIL"
        assert "at least 5" in result[0].status_extended

    def test_invalid_minimums_in_config_use_the_defaults(self):
        for invalid in ("three", 0, -1, 2.5, True, None):
            result = run_with_services(
                [make_service(master=2, vnf=2)],
                {"oneke_min_master_nodes": invalid},
            )

            assert result[0].status == "FAIL", invalid
            assert "at least 3" in result[0].status_extended

    def test_one_finding_per_service(self):
        result = run_with_services(
            [
                make_service(master=3, vnf=2, service_id="5"),
                make_service(master=1, vnf=1, service_id="6", name="staging"),
            ]
        )

        assert [finding.status for finding in result] == ["PASS", "FAIL"]
        assert [finding.resource_id for finding in result] == ["5", "6"]
