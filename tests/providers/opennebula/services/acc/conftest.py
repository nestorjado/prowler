import importlib
from types import SimpleNamespace
from unittest import mock

from tests.providers.opennebula.opennebula_fixtures import (
    set_mocked_opennebula_provider,
)

ACC_SERVICE_MODULE = "prowler.providers.opennebula.services.acc.acc_service"

USER_NAME = "alice"
# Recognizable test tokens: no dictionary words and no runs of digits, so a
# fragment of them cannot show up in a message by coincidence.
NON_EXPIRING_TOKEN_VALUE = "Zq7Xw9Kp4VjT2mNb8RhL"
EXPIRING_TOKEN_VALUE = "Gf5Yd3Hs6WcU1nBx0PkM"


def make_token(value, expiration):
    return {"value": value, "expiration": expiration}


def non_expiring_token():
    return make_token(NON_EXPIRING_TOKEN_VALUE, -1)


def expiring_token():
    return make_token(EXPIRING_TOKEN_VALUE, 3600)


def make_user(tokens=None, name=USER_NAME, user_id="2"):
    with _mocked_provider():
        acc_service = importlib.import_module(ACC_SERVICE_MODULE)
    return acc_service.User(
        id=user_id,
        gid=[1],
        name=name,
        password="0" * 64,
        group="users",
        auth_driver="core",
        enabled=True,
        weak_password=False,
        tokens=tokens or [],
    )


def make_acc_client(users):
    acc_client = mock.MagicMock()
    acc_client.users = users
    return acc_client


def make_acc_service(pool_users, users_info):
    """Build a real ACCService on top of a mocked OpenNebula API client.

    Args:
        pool_users: objects returned in ``userpool.info().USER``.
        users_info: dict of user id -> object returned by ``user.info(id)``.
    """
    provider = set_mocked_opennebula_provider()
    provider.session.client.userpool.info.return_value = SimpleNamespace(
        USER=pool_users
    )
    provider.session.client.user.info.side_effect = lambda user_id: users_info[user_id]
    with _mocked_provider(provider):
        acc_service = importlib.import_module(ACC_SERVICE_MODULE)
        with _without_password_dictionary(acc_service):
            return acc_service.ACCService(provider)


def run_check(module_path, class_name, acc_client):
    with _mocked_provider():
        acc_service = importlib.import_module(ACC_SERVICE_MODULE)
        with (
            _without_password_dictionary(acc_service),
            mock.patch(f"{module_path}.acc_client", new=acc_client),
        ):
            check_module = importlib.import_module(module_path)
            check = getattr(check_module, class_name)()
            return check.execute()


def token_fragments(token_value, min_length=3):
    """Every substring of the token with at least ``min_length`` characters."""
    return {
        token_value[start:end]
        for start in range(len(token_value))
        for end in range(start + min_length, len(token_value) + 1)
    }


def leaked_fragments(text, token_values, min_length=3):
    """Fragments of any of the tokens that appear in ``text``."""
    return sorted(
        fragment
        for token_value in token_values
        for fragment in token_fragments(token_value, min_length)
        if fragment in text
    )


def _mocked_provider(provider=None):
    return mock.patch(
        "prowler.providers.common.provider.Provider.get_global_provider",
        return_value=provider or set_mocked_opennebula_provider(),
    )


def _without_password_dictionary(acc_service):
    # The weak password dictionary is not needed here and is slow to load.
    return mock.patch.object(
        acc_service.ACCService,
        "_load_common_password_hashes_",
        return_value=set(),
    )
