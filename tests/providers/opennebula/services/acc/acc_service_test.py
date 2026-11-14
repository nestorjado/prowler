import hashlib

from tests.providers.opennebula.opennebula_fixtures import parse_api_xml
from tests.providers.opennebula.services.acc.conftest import (
    EXPIRING_TOKEN_VALUE,
    NON_EXPIRING_TOKEN_VALUE,
    PASSWORD_HASH,
    USER_NAME,
    expiring_token,
    leaked_fragments,
    make_acc_service,
    make_api_token,
    make_api_user,
    make_api_user_info,
    make_user,
    user_xml,
    non_expiring_token,
)

TOKEN_VALUES = [NON_EXPIRING_TOKEN_VALUE, EXPIRING_TOKEN_VALUE]


class TestACCService:
    def test_get_users(self):
        acc_service = make_acc_service(
            pool_users=[
                make_api_user(),
                make_api_user(user_id="0", name="oneadmin", group_ids=[0]),
            ],
            users_info={2: make_api_user_info(), 0: make_api_user_info()},
        )

        assert [user.name for user in acc_service.users] == [USER_NAME, "oneadmin"]
        assert acc_service.users[0].id == "2"
        assert acc_service.users[0].gid == [1]
        assert acc_service.users[0].group == "users"
        assert acc_service.users[0].auth_driver == "core"
        assert acc_service.users[0].enabled is True
        assert acc_service.users[0].tokens == []

    def test_get_user_tokens(self):
        acc_service = make_acc_service(
            pool_users=[make_api_user()],
            users_info={
                2: make_api_user_info(
                    [
                        make_api_token(NON_EXPIRING_TOKEN_VALUE, -1),
                        make_api_token(EXPIRING_TOKEN_VALUE, 3600),
                    ]
                )
            },
        )

        assert acc_service.users[0].tokens == [
            {"value": NON_EXPIRING_TOKEN_VALUE, "expiration": -1},
            {"value": EXPIRING_TOKEN_VALUE, "expiration": 3600},
        ]

    # H009: the secrets stay available to the checks...
    def test_user_keeps_secrets_for_the_checks(self):
        user = make_user(tokens=[non_expiring_token(), expiring_token()])

        assert user.password == PASSWORD_HASH
        assert len(user.tokens) == 2

    # ...but are left out of everything that can end up in a report or a log.
    def test_user_dict_excludes_secrets(self):
        user = make_user(tokens=[non_expiring_token(), expiring_token()])

        assert sorted(user.dict()) == [
            "auth_driver",
            "enabled",
            "gid",
            "group",
            "id",
            "name",
            "weak_password",
        ]
        assert sorted(user.model_dump()) == sorted(user.dict())

    def test_user_text_representations_exclude_secrets(self):
        user = make_user(tokens=[non_expiring_token(), expiring_token()])

        for text in (repr(user), str(user), user.model_dump_json()):
            assert USER_NAME in text
            assert leaked_fragments(text, TOKEN_VALUES) == []
            assert leaked_fragments(text, [PASSWORD_HASH], 8) == []

    # H017 (provisional): the API binding may return the ID as an int. It must
    # not leave the list of users empty.
    def test_get_users_with_integer_id(self):
        acc_service = make_acc_service(
            pool_users=[make_api_user(user_id=2)],
            users_info={
                2: make_api_user_info(make_api_token(NON_EXPIRING_TOKEN_VALUE, -1))
            },
        )

        assert len(acc_service.users) == 1
        assert acc_service.users[0].id == "2"
        assert len(acc_service.users[0].tokens) == 1

    def test_user_id_as_integer_or_text(self):
        assert make_user(user_id=2).id == "2"
        assert make_user(user_id="2").id == "2"

    def test_weak_passwords_are_flagged(self):
        weak_hash = hashlib.sha256(b"letmein").hexdigest()

        acc_service = make_acc_service(
            pool_users=[
                make_api_user(user_id="2", name="alice", password=weak_hash),
                make_api_user(user_id="3", name="bob"),
            ],
            users_info={2: make_api_user_info(), 3: make_api_user_info()},
            common_password_hashes={weak_hash},
        )

        assert [user.weak_password for user in acc_service.users] == [True, False]

    # The same service on objects parsed by pyone, with the types of the real
    # binding: numeric IDs, a list of tokens and the expiration time as text.
    def test_get_users_from_api_xml(self):
        tokens = [(NON_EXPIRING_TOKEN_VALUE, -1), (EXPIRING_TOKEN_VALUE, 1800000000)]
        user_pool = parse_api_xml(f"<USER_POOL>{user_xml()}</USER_POOL>")
        user_info = parse_api_xml(user_xml(tokens=tokens))

        acc_service = make_acc_service(
            pool_users=user_pool.USER, users_info={2: user_info}
        )

        assert len(acc_service.users) == 1
        user = acc_service.users[0]
        assert user.id == "2"
        assert user.name == USER_NAME
        assert user.gid == [1]
        assert user.group == "users"
        assert user.auth_driver == "core"
        assert user.enabled is True
        assert user.tokens == [
            {"value": NON_EXPIRING_TOKEN_VALUE, "expiration": -1},
            {"value": EXPIRING_TOKEN_VALUE, "expiration": 1800000000},
        ]

    def test_get_single_token_from_api_xml(self):
        user_pool = parse_api_xml(f"<USER_POOL>{user_xml()}</USER_POOL>")
        user_info = parse_api_xml(user_xml(tokens=[(NON_EXPIRING_TOKEN_VALUE, -1)]))

        acc_service = make_acc_service(
            pool_users=user_pool.USER, users_info={2: user_info}
        )

        assert acc_service.users[0].tokens == [
            {"value": NON_EXPIRING_TOKEN_VALUE, "expiration": -1}
        ]
