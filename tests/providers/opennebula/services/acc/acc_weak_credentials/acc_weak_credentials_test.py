from tests.providers.opennebula.services.acc.conftest import (
    PASSWORD_HASH,
    leaked_fragments,
    make_acc_client,
    make_user,
    run_check,
    serialize_report,
)

MODULE = "prowler.providers.opennebula.services.acc.acc_weak_credentials.acc_weak_credentials"
CLASS = "acc_weak_credentials"


def run_with_users(users):
    return run_check(MODULE, CLASS, make_acc_client(users))


class TestAccWeakCredentials:
    def test_no_users(self):
        result = run_with_users([])

        assert len(result) == 0

    def test_password_not_in_dictionary_pass(self):
        result = run_with_users([make_user(name="alice", weak_password=False)])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "alice" in result[0].status_extended
        assert result[0].resource_name == "alice"

    def test_password_in_dictionary_fail(self):
        result = run_with_users([make_user(name="alice", weak_password=True)])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "alice" in result[0].status_extended

    def test_one_finding_per_user(self):
        result = run_with_users(
            [
                make_user(name="alice", user_id="2", weak_password=True),
                make_user(name="bob", user_id="3", weak_password=False),
            ]
        )

        assert [finding.status for finding in result] == ["FAIL", "PASS"]

    def test_report_does_not_leak_password_hash(self):
        result = run_with_users([make_user(name="alice", weak_password=True)])

        assert leaked_fragments(serialize_report(result[0]), [PASSWORD_HASH], 8) == []
