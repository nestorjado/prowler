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


def run_with_users(users, users_with_common_password=()):
    return run_check(MODULE, CLASS, make_acc_client(users, users_with_common_password))


class TestAccWeakCredentials:
    def test_no_users(self):
        result = run_with_users([])

        assert len(result) == 0

    def test_password_not_in_dictionary_pass(self):
        result = run_with_users([make_user(name="alice")])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "alice" in result[0].status_extended
        assert result[0].resource_name == "alice"

    def test_password_in_dictionary_fail(self):
        result = run_with_users([make_user(name="alice")], ["alice"])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "alice" in result[0].status_extended

    def test_one_finding_per_user(self):
        result = run_with_users(
            [
                make_user(name="alice", user_id="2"),
                make_user(name="bob", user_id="3"),
            ],
            ["alice"],
        )

        assert [finding.status for finding in result] == ["FAIL", "PASS"]

    def test_report_does_not_leak_password_hash(self):
        result = run_with_users([make_user(name="alice")], ["alice"])

        assert leaked_fragments(serialize_report(result[0]), [PASSWORD_HASH], 8) == []
        assert "weak_password" not in result[0].resource

    # H014: not being in the list does not make a password strong.
    def test_pass_message_does_not_claim_a_strong_password(self):
        result = run_with_users([make_user(name="alice")])

        assert result[0].status == "PASS"
        assert "strong" not in result[0].status_extended.lower().replace(
            "not prove that the password is strong", ""
        )
        assert "common passwords" in result[0].status_extended

    # H014: only the core driver stores a password hash in OpenNebula.
    def test_user_with_external_driver_manual(self):
        result = run_with_users(
            [make_user(name="carol", auth_driver="ldap")], ["carol"]
        )

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert "carol" in result[0].status_extended
        assert "ldap" in result[0].status_extended

    def test_external_driver_is_not_compared_with_the_dictionary(self):
        acc_client = make_acc_client([make_user(name="carol", auth_driver="x509")])

        run_check(MODULE, CLASS, acc_client)

        assert acc_client.is_password_in_common_list.call_count == 0

    # serveradmin and the other accounts of the server_* drivers belong to the
    # OpenNebula services: the finding must say why they are not evaluated.
    def test_service_account_manual_with_its_own_message(self):
        result = run_with_users(
            [make_user(name="serveradmin", user_id="1", auth_driver="server_cipher")],
            ["serveradmin"],
        )

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert "serveradmin" in result[0].status_extended
        assert "server_cipher" in result[0].status_extended
        assert "service account" in result[0].status_extended
        assert "not stored in OpenNebula" not in result[0].status_extended

    def test_server_x509_account_is_a_service_account(self):
        result = run_with_users(
            [make_user(name="flow", user_id="9", auth_driver="server_x509")]
        )

        assert result[0].status == "MANUAL"
        assert "service account" in result[0].status_extended

    def test_service_account_is_not_compared_with_the_dictionary(self):
        acc_client = make_acc_client(
            [make_user(name="serveradmin", auth_driver="server_cipher")]
        )

        run_check(MODULE, CLASS, acc_client)

        assert acc_client.is_password_in_common_list.call_count == 0

    def test_mixed_drivers(self):
        result = run_with_users(
            [
                make_user(name="alice", user_id="2"),
                make_user(name="bob", user_id="3"),
                make_user(name="carol", user_id="4", auth_driver="ldap"),
                make_user(name="serveradmin", user_id="1", auth_driver="server_cipher"),
            ],
            ["alice"],
        )

        assert [finding.status for finding in result] == [
            "FAIL",
            "PASS",
            "MANUAL",
            "MANUAL",
        ]
