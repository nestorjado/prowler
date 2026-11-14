from tests.providers.opennebula.services.acc.conftest import (
    make_acc_client,
    make_user,
    run_check,
)

MODULE = (
    "prowler.providers.opennebula.services.acc.acc_oneadmin_group.acc_oneadmin_group"
)
CLASS = "acc_oneadmin_group"


def run_with_users(users):
    return run_check(MODULE, CLASS, make_acc_client(users))


class TestAccOneadminGroup:
    def test_no_users(self):
        result = run_with_users([])

        assert len(result) == 0

    def test_user_not_in_oneadmin_group_pass(self):
        result = run_with_users([make_user(name="alice", group="users", gid=[1])])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "alice" in result[0].status_extended
        assert result[0].resource_name == "alice"
        assert result[0].resource_id == "2"

    def test_user_with_oneadmin_as_primary_group_fail(self):
        result = run_with_users([make_user(name="alice", group="oneadmin", gid=[0])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "alice" in result[0].status_extended

    def test_user_with_oneadmin_as_secondary_group_fail(self):
        result = run_with_users([make_user(name="alice", group="users", gid=[1, 0])])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "alice" in result[0].status_extended

    def test_oneadmin_user_pass(self):
        result = run_with_users(
            [make_user(name="oneadmin", user_id="0", group="oneadmin", gid=[0])]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "oneadmin" in result[0].status_extended

    def test_serveradmin_user_pass(self):
        result = run_with_users(
            [make_user(name="serveradmin", user_id="1", group="oneadmin", gid=[0])]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_one_finding_per_user(self):
        result = run_with_users(
            [
                make_user(name="oneadmin", user_id="0", group="oneadmin", gid=[0]),
                make_user(name="alice", user_id="2", group="users", gid=[1]),
                make_user(name="mallory", user_id="3", group="oneadmin", gid=[0]),
            ]
        )

        assert [finding.status for finding in result] == ["PASS", "PASS", "FAIL"]
        assert [finding.resource_name for finding in result] == [
            "oneadmin",
            "alice",
            "mallory",
        ]
