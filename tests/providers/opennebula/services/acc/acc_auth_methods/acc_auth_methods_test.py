from tests.providers.opennebula.services.acc.conftest import (
    OPENNEBULA_ENDPOINT,
    PASSWORD_HASH,
    leaked_fragments,
    make_acc_client,
    make_user,
    run_check,
    serialize_report,
)

MODULE = "prowler.providers.opennebula.services.acc.acc_auth_methods.acc_auth_methods"
CLASS = "acc_auth_methods"


def run_with_users(users):
    return run_check(MODULE, CLASS, make_acc_client(users))


class TestAccAuthMethods:
    # H008: the check crashed (UnboundLocalError) when there were no users.
    def test_no_users(self):
        result = run_with_users([])

        assert len(result) == 0

    def test_only_system_accounts(self):
        result = run_with_users(
            [make_user(name="serveradmin", user_id="1", auth_driver="server_cipher")]
        )

        assert len(result) == 0

    def test_all_users_core_fail(self):
        result = run_with_users(
            [
                make_user(name="alice", user_id="2"),
                make_user(name="bob", user_id="3"),
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "core" in result[0].status_extended

    def test_system_accounts_are_ignored_fail(self):
        result = run_with_users(
            [
                make_user(name="alice", user_id="2"),
                make_user(name="serveradmin", user_id="1", auth_driver="server_cipher"),
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"

    def test_core_and_stronger_drivers_manual(self):
        result = run_with_users(
            [
                make_user(name="alice", user_id="2"),
                make_user(name="carol", user_id="4", auth_driver="ldap"),
            ]
        )

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert "alice" in result[0].status_extended
        assert "carol" in result[0].status_extended
        assert "ldap" in result[0].status_extended

    def test_all_users_stronger_drivers_pass(self):
        result = run_with_users(
            [
                make_user(name="carol", user_id="4", auth_driver="ldap"),
                make_user(name="dave", user_id="5", auth_driver="x509"),
            ]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "ldap" in result[0].status_extended
        assert "x509" in result[0].status_extended

    # Not being "core" does not make a driver strong: only the drivers of the
    # list of accepted ones count.
    def test_pass_message_does_not_call_every_driver_stronger(self):
        result = run_with_users(
            [make_user(name="dave", user_id="5", auth_driver="x509")]
        )

        assert result[0].status == "PASS"
        assert "stronger" not in result[0].status_extended
        assert "x509" in result[0].status_extended

    def test_all_accepted_drivers_pass(self):
        result = run_with_users(
            [
                make_user(name="a", user_id="4", auth_driver="ssh"),
                make_user(name="b", user_id="5", auth_driver="x509"),
                make_user(name="c", user_id="6", auth_driver="saml"),
            ]
        )

        assert result[0].status == "PASS"
        assert "TLS" not in result[0].status_extended

    # The API does not show whether the connection to the LDAP server is encrypted
    def test_ldap_pass_asks_to_review_tls(self):
        result = run_with_users(
            [make_user(name="carol", user_id="4", auth_driver="ldap")]
        )

        assert result[0].status == "PASS"
        assert "ldap" in result[0].status_extended
        assert "TLS" in result[0].status_extended

    def test_unknown_driver_manual(self):
        for driver in ("dummy", "public", "my_driver"):
            result = run_with_users(
                [
                    make_user(name="carol", user_id="4", auth_driver="ldap"),
                    make_user(name="eve", user_id="6", auth_driver=driver),
                ]
            )

            assert len(result) == 1
            assert result[0].status == "MANUAL", driver
            assert driver in result[0].status_extended
            assert "eve" in result[0].status_extended

    def test_only_unknown_drivers_manual(self):
        result = run_with_users(
            [make_user(name="eve", user_id="6", auth_driver="dummy")]
        )

        assert result[0].status == "MANUAL"
        assert "dummy" in result[0].status_extended

    def test_core_and_unknown_driver_manual(self):
        result = run_with_users(
            [
                make_user(name="alice", user_id="2"),
                make_user(name="eve", user_id="6", auth_driver="dummy"),
            ]
        )

        assert result[0].status == "MANUAL"
        assert "alice" in result[0].status_extended
        assert "dummy" in result[0].status_extended

    def test_server_x509_accounts_are_ignored(self):
        result = run_with_users(
            [
                make_user(name="alice", user_id="2"),
                make_user(name="flow", user_id="9", auth_driver="server_x509"),
            ]
        )

        assert result[0].status == "FAIL"
        assert "flow" not in result[0].status_extended

    def test_message_does_not_depend_on_user_order(self):
        users = [
            make_user(name="alice", user_id="2"),
            make_user(name="carol", user_id="4", auth_driver="ldap"),
            make_user(name="dave", user_id="5", auth_driver="x509"),
        ]

        result = run_with_users(users)
        reversed_result = run_with_users(list(reversed(users)))

        assert result[0].status_extended == reversed_result[0].status_extended

    # The check evaluates the whole installation: the resource of the finding
    # must not be whichever user happened to be the last of the list.
    def test_resource_is_the_installation(self):
        result = run_with_users(
            [
                make_user(name="alice", user_id="2"),
                make_user(name="bob", user_id="3"),
            ]
        )

        assert result[0].resource_id == OPENNEBULA_ENDPOINT
        assert result[0].resource_name == "opennebula.test"
        assert result[0].resource == {
            "id": OPENNEBULA_ENDPOINT,
            "name": "opennebula.test",
        }

    def test_resource_does_not_depend_on_user_order(self):
        users = [
            make_user(name="alice", user_id="2"),
            make_user(name="carol", user_id="4", auth_driver="ldap"),
        ]

        result = run_with_users(users)
        reversed_result = run_with_users(list(reversed(users)))

        assert result[0].resource == reversed_result[0].resource

    def test_report_does_not_leak_secrets(self):
        result = run_with_users([make_user(name="alice", user_id="2")])

        serialized_report = serialize_report(result[0])

        assert leaked_fragments(serialized_report, [PASSWORD_HASH], 8) == []
        assert "tokens" not in result[0].resource
        assert "password" not in result[0].resource
