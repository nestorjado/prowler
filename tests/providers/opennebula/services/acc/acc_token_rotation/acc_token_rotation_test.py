import json
from types import SimpleNamespace

from tests.providers.opennebula.services.acc.conftest import (
    EXPIRING_TOKEN_VALUE,
    NON_EXPIRING_TOKEN_VALUE,
    USER_NAME,
    expiring_token,
    leaked_fragments,
    make_acc_client,
    make_acc_service,
    make_user,
    non_expiring_token,
    run_check,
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

    # H009: no part of a token may reach the serialized report (resource included).
    def test_report_does_not_leak_token(self):
        result = run_with_tokens([non_expiring_token(), expiring_token()])

        serialized_report = json.dumps(vars(result[0]), default=vars)

        assert USER_NAME in serialized_report
        assert leaked_fragments(serialized_report, TOKEN_VALUES) == []

    # H016 (provisional): with a single token the API value is not converted to
    # int, so an EXPIRATION_TIME received as the text "-1" must still be a FAIL.
    def test_single_token_expiration_as_string_fail(self):
        acc_service = make_acc_service(
            pool_users=[
                SimpleNamespace(
                    ID="2",
                    GROUPS=SimpleNamespace(ID=[1]),
                    NAME=USER_NAME,
                    PASSWORD="0" * 64,
                    GNAME="users",
                    AUTH_DRIVER="core",
                    ENABLED=True,
                )
            ],
            users_info={
                2: SimpleNamespace(
                    LOGIN_TOKEN=SimpleNamespace(
                        TOKEN=NON_EXPIRING_TOKEN_VALUE, EXPIRATION_TIME="-1"
                    )
                )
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
            pool_users=[
                SimpleNamespace(
                    ID="2",
                    GROUPS=SimpleNamespace(ID=[1]),
                    NAME=USER_NAME,
                    PASSWORD="0" * 64,
                    GNAME="users",
                    AUTH_DRIVER="core",
                    ENABLED=True,
                )
            ],
            users_info={
                2: SimpleNamespace(
                    LOGIN_TOKEN=[
                        SimpleNamespace(
                            TOKEN=NON_EXPIRING_TOKEN_VALUE, EXPIRATION_TIME="-1"
                        ),
                        SimpleNamespace(
                            TOKEN=EXPIRING_TOKEN_VALUE, EXPIRATION_TIME="3600"
                        ),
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
