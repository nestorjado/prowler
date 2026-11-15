import pytest

from tests.providers.opennebula.opennebula_fixtures import run_check
from tests.providers.opennebula.services.oneke.conftest import (
    OWNER_ONLY,
    SERVICE_NAME,
    make_oneke_client,
    make_service,
)

MODULE = (
    "prowler.providers.opennebula.services.oneke."
    "oneke_service_permissions.oneke_service_permissions"
)
CLASS = "oneke_service_permissions"
CLIENT = "oneke_client"


def run_with_services(services):
    return run_check(MODULE, CLASS, CLIENT, make_oneke_client(services))


class TestOneKEServicePermissions:
    def test_no_services(self):
        result = run_with_services([])

        assert len(result) == 0

    # The permissions of a new service: use and manage for its owner only
    def test_owner_only_pass(self):
        result = run_with_services([make_service(permissions=OWNER_ONLY)])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert SERVICE_NAME in result[0].status_extended
        assert "um- --- ---" in result[0].status_extended
        assert result[0].resource_name == SERVICE_NAME
        assert result[0].resource_id == "5"

    def test_group_use_pass(self):
        result = run_with_services([make_service(permissions="110100000")])

        assert result[0].status == "PASS"
        assert "um- u-- ---" in result[0].status_extended

    def test_other_use_fail(self):
        result = run_with_services([make_service(permissions="110100100")])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert SERVICE_NAME in result[0].status_extended
        assert "um- u-- u--" in result[0].status_extended
        assert "use" in result[0].status_extended
        assert "manage" not in result[0].status_extended

    def test_other_manage_fail(self):
        result = run_with_services([make_service(permissions="110110110")])

        assert result[0].status == "FAIL"
        assert "use and manage" in result[0].status_extended

    def test_other_admin_fail(self):
        result = run_with_services([make_service(permissions="111111111")])

        assert result[0].status == "FAIL"
        assert "use, manage and admin" in result[0].status_extended

    @pytest.mark.parametrize("other", ["100", "010", "001", "101", "011"])
    def test_any_permission_for_others_fail(self, other):
        result = run_with_services([make_service(permissions=f"110000{other}")])

        assert result[0].status == "FAIL"

    # The members of the group can change or delete the cluster
    @pytest.mark.parametrize("group", ["010", "001", "110", "111"])
    def test_group_manage_or_admin_fail(self, group):
        result = run_with_services([make_service(permissions=f"110{group}000")])

        assert result[0].status == "FAIL"
        assert "group" in result[0].status_extended

    def test_one_finding_per_service(self):
        result = run_with_services(
            [
                make_service(permissions=OWNER_ONLY, service_id="5"),
                make_service(permissions="110000100", service_id="6", name="staging"),
            ]
        )

        assert [finding.status for finding in result] == ["PASS", "FAIL"]
        assert [finding.resource_id for finding in result] == ["5", "6"]
