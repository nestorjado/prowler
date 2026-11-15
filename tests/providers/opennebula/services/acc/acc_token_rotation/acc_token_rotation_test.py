from tests.providers.opennebula.services.acc.conftest import (
    EXPIRING_TOKEN_VALUE,
    NON_EXPIRING_TOKEN_VALUE,
    PASSWORD_HASH,
    USER_NAME,
    expiring_token,
    leaked_fragments,
    make_acc_client,
    make_acc_service,
    make_api_token,
    make_api_user,
    make_api_user_info,
    make_user,
    non_expiring_token,
    run_check,
    serialize_report,
)

MODULE = (
    "prowler.providers.opennebula.services.acc.acc_token_rotation.acc_token_rotation"
)
CLASS = "acc_token_rotation"

TOKEN_VALUES = [NON_EXPIRING_TOKEN_VALUE, EXPIRING_TOKEN_VALUE]


def run_with_tokens(tokens):
    user = make_user(tokens=tokens)
    return run_check(MODULE, CLASS, make_acc_client([user]))


class TestAccTokenRotation:
    def test_no_users(self):
        result = run_check(MODULE, CLASS, make_acc_client([]))

        assert len(result) == 0

    def test_no_tokens_pass(self):
        result = run_with_tokens([])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert USER_NAME in result[0].status_extended

    def test_only_expiring_pass(self):
        result = run_with_tokens([expiring_token()])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert USER_NAME in result[0].status_extended

    def test_only_non_expiring_fail(self):
        result = run_with_tokens([non_expiring_token()])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert USER_NAME in result[0].status_extended

    # H013: the result must not depend on the order of the tokens.
    def test_non_expiring_first_then_expiring_fail(self):
        result = run_with_tokens([non_expiring_token(), expiring_token()])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert USER_NAME in result[0].status_extended

    def test_expiring_first_then_non_expiring_fail(self):
        result = run_with_tokens([expiring_token(), non_expiring_token()])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert USER_NAME in result[0].status_extended

    def test_result_independent_of_token_order(self):
        non_expiring_first = run_with_tokens([non_expiring_token(), expiring_token()])
        expiring_first = run_with_tokens([expiring_token(), non_expiring_token()])

        assert non_expiring_first[0].status == expiring_first[0].status
        assert (
            non_expiring_first[0].status_extended == expiring_first[0].status_extended
        )

    # H013 / H009: the message must not disclose any part of a token.
    def test_message_does_not_leak_token(self):
        for tokens in (
            [non_expiring_token()],
            [expiring_token()],
            [non_expiring_token(), expiring_token()],
            [expiring_token(), non_expiring_token()],
        ):
            result = run_with_tokens(tokens)

            assert leaked_fragments(result[0].status_extended, TOKEN_VALUES) == []

    # H009: no secret may reach the serialized report (resource included).
    def test_report_does_not_leak_token(self):
        result = run_with_tokens([non_expiring_token(), expiring_token()])

        serialized_report = serialize_report(result[0])

        assert USER_NAME in serialized_report
        assert leaked_fragments(serialized_report, TOKEN_VALUES) == []
        assert leaked_fragments(serialized_report, [PASSWORD_HASH], 8) == []
        assert sorted(result[0].resource) == [
            "auth_driver",
            "enabled",
            "gid",
            "group",
            "id",
            "name",
        ]

    # H016 (provisional): with a single token the API value is not converted to
    # int, so an EXPIRATION_TIME received as the text "-1" must still be a FAIL.
    def test_single_token_expiration_as_string_fail(self):
        acc_service = make_acc_service(
            pool_users=[make_api_user()],
            users_info={
                2: make_api_user_info(make_api_token(NON_EXPIRING_TOKEN_VALUE, "-1"))
            },
        )
        assert len(acc_service.users) == 1
        assert len(acc_service.users[0].tokens) == 1

        result = run_check(MODULE, CLASS, acc_service)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert USER_NAME in result[0].status_extended

    def test_several_tokens_expiration_as_string_fail(self):
        acc_service = make_acc_service(
            pool_users=[make_api_user()],
            users_info={
                2: make_api_user_info(
                    [
                        make_api_token(NON_EXPIRING_TOKEN_VALUE, "-1"),
                        make_api_token(EXPIRING_TOKEN_VALUE, "3600"),
                    ]
                )
            },
        )
        assert [token["expiration"] for token in acc_service.users[0].tokens] == [
            -1,
            3600,
        ]

        result = run_check(MODULE, CLASS, acc_service)

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert USER_NAME in result[0].status_extended

    # A token whose expiration cannot be read must not be hidden nor counted
    # as a token with expiration.
    def test_unreadable_expiration_manual(self):
        acc_service = make_acc_service(
            pool_users=[make_api_user()],
            users_info={
                2: make_api_user_info(
                    [
                        make_api_token(NON_EXPIRING_TOKEN_VALUE, "never"),
                        make_api_token(EXPIRING_TOKEN_VALUE, "3600"),
                    ]
                )
            },
        )
        assert [token["expiration"] for token in acc_service.users[0].tokens] == [
            None,
            3600,
        ]

        result = run_check(MODULE, CLASS, acc_service)

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert USER_NAME in result[0].status_extended
        assert leaked_fragments(result[0].status_extended, TOKEN_VALUES) == []

    def test_missing_expiration_manual(self):
        result = run_with_tokens([{"value": EXPIRING_TOKEN_VALUE, "expiration": None}])

        assert len(result) == 1
        assert result[0].status == "MANUAL"

    def test_non_expiring_token_wins_over_unreadable_expiration_fail(self):
        result = run_with_tokens(
            [
                {"value": EXPIRING_TOKEN_VALUE, "expiration": None},
                non_expiring_token(),
            ]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"


class TestAccTokenRotationUnreadTokens:
    # H022: when the tokens of a user cannot be read, the user was reported
    # as having no tokens (PASS).
    def test_user_whose_tokens_could_not_be_read_manual(self):
        # user.info fails for the user: there is no answer for its ID
        acc_service = make_acc_service(pool_users=[make_api_user()], users_info={})

        result = run_check(MODULE, CLASS, acc_service)

        assert len(result) == 1
        assert result[0].status == "MANUAL"
        assert USER_NAME in result[0].status_extended
        assert "could not be read" in result[0].status_extended
        assert "no API tokens" not in result[0].status_extended

    def test_only_the_user_that_failed_is_manual(self):
        acc_service = make_acc_service(
            pool_users=[
                make_api_user(user_id="2", name="alice"),
                make_api_user(user_id="3", name="bob"),
            ],
            users_info={3: make_api_user_info()},
        )

        result = run_check(MODULE, CLASS, acc_service)

        assert {finding.resource_name: finding.status for finding in result} == {
            "alice": "MANUAL",
            "bob": "PASS",
        }

    def test_tokens_read_is_not_part_of_the_report_resource(self):
        acc_service = make_acc_service(pool_users=[make_api_user()], users_info={})

        result = run_check(MODULE, CLASS, acc_service)

        assert "tokens_read" not in result[0].resource
