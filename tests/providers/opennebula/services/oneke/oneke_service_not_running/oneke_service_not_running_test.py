import pytest

from tests.providers.opennebula.opennebula_fixtures import run_check
from tests.providers.opennebula.services.oneke.conftest import (
    SERVICE_NAME,
    STATE_DEPLOYING,
    STATE_FAILED_DEPLOYING,
    STATE_RUNNING,
    STATE_SCALING,
    STATE_WARNING,
    make_oneke_client,
    make_service,
)

MODULE = (
    "prowler.providers.opennebula.services.oneke."
    "oneke_service_not_running.oneke_service_not_running"
)
CLASS = "oneke_service_not_running"
CLIENT = "oneke_client"


def run_with_services(services):
    return run_check(MODULE, CLASS, CLIENT, make_oneke_client(services))


class TestOneKEServiceNotRunning:
    def test_no_services(self):
        result = run_with_services([])

        assert len(result) == 0

    def test_running_pass(self):
        result = run_with_services([make_service(state=STATE_RUNNING)])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert SERVICE_NAME in result[0].status_extended
        assert "RUNNING" in result[0].status_extended
        assert result[0].resource_name == SERVICE_NAME
        assert result[0].resource_id == "5"

    def test_warning_fail(self):
        result = run_with_services([make_service(state=STATE_WARNING)])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert SERVICE_NAME in result[0].status_extended
        assert "WARNING" in result[0].status_extended

    def test_failed_deploying_fail(self):
        result = run_with_services([make_service(state=STATE_FAILED_DEPLOYING)])

        assert result[0].status == "FAIL"
        assert "FAILED_DEPLOYING" in result[0].status_extended

    # Every state that reports an error, and DONE (the service has ended)
    @pytest.mark.parametrize("state", [4, 5, 6, 7, 9, 13, 14])
    def test_failure_states_fail(self, state):
        result = run_with_services([make_service(state=state)])

        assert result[0].status == "FAIL"

    # An operation is in progress: the result would change by itself
    @pytest.mark.parametrize("state", [0, 1, 3, 8, 10, 11, 12, 15])
    def test_transitional_states_manual(self, state):
        result = run_with_services([make_service(state=state)])

        assert result[0].status == "MANUAL"

    def test_scaling_manual_names_the_state(self):
        result = run_with_services([make_service(state=STATE_SCALING)])

        assert result[0].status == "MANUAL"
        assert "SCALING" in result[0].status_extended

    def test_unknown_state_manual(self):
        for state in (None, 99):
            result = run_with_services([make_service(state=state)])

            assert result[0].status == "MANUAL"
            assert "could not be" in result[0].status_extended

    def test_one_finding_per_service(self):
        result = run_with_services(
            [
                make_service(state=STATE_RUNNING, service_id="5"),
                make_service(state=STATE_DEPLOYING, service_id="6", name="staging"),
                make_service(state=STATE_WARNING, service_id="7", name="lab"),
            ]
        )

        assert [finding.status for finding in result] == ["PASS", "MANUAL", "FAIL"]
        assert [finding.resource_id for finding in result] == ["5", "6", "7"]
