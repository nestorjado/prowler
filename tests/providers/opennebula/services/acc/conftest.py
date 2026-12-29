import importlib
from types import SimpleNamespace
from unittest import mock

from prowler.providers.opennebula.lib.service.service import (
    installation_from_endpoint,
)
from tests.providers.opennebula.opennebula_fixtures import (  # noqa: F401
    OPENNEBULA_ENDPOINT,
    leaked_fragments,
    serialize_report,
    set_mocked_opennebula_provider,
)

ACC_SERVICE_MODULE = "prowler.providers.opennebula.services.acc.acc_service"

USER_NAME = "alice"
# Recognizable test tokens: no dictionary words and no runs of digits, so a
# fragment of them cannot show up in a message by coincidence.
NON_EXPIRING_TOKEN_VALUE = "Zq7Xw9Kp4VjT2mNb8RhL"
EXPIRING_TOKEN_VALUE = "Gf5Yd3Hs6WcU1nBx0PkM"
# Stands for the SHA-256 hash that OpenNebula stores for the "core" driver.
PASSWORD_HASH = "9b74c9897bac770ffc029102a200c5de" * 2


def make_token(value, expiration):
    return {"value": value, "expiration": expiration}


def non_expiring_token():
    return make_token(NON_EXPIRING_TOKEN_VALUE, -1)


def expiring_token():
    return make_token(EXPIRING_TOKEN_VALUE, 3600)


def make_user(
    tokens=None,
    name=USER_NAME,
    user_id="2",
    auth_driver="core",
    group="users",
    gid=None,
    password=PASSWORD_HASH,
):
    with _mocked_provider():
        acc_service = importlib.import_module(ACC_SERVICE_MODULE)
    return acc_service.User(
        id=user_id,
        gid=gid if gid is not None else [1],
        name=name,
        password=password,
        group=group,
        auth_driver=auth_driver,
        enabled=True,
        tokens=tokens or [],
    )


def make_acc_client(users, users_with_common_password=()):
    """A mocked acc client.

    ``users_with_common_password`` holds the names of the users whose password
    the client reports as found in the list of common passwords.
    """
    acc_client = mock.MagicMock()
    acc_client.users = users
    acc_client.installation = installation_from_endpoint(OPENNEBULA_ENDPOINT)
    acc_client.is_password_in_common_list.side_effect = lambda user: (
        user.name in users_with_common_password
    )
    return acc_client


def make_api_user(
    user_id="2",
    name=USER_NAME,
    group_ids=None,
    group="users",
    password=PASSWORD_HASH,
    auth_driver="core",
):
    """A user as returned in ``userpool.info().USER``."""
    return SimpleNamespace(
        ID=user_id,
        GROUPS=SimpleNamespace(ID=group_ids or [1]),
        NAME=name,
        PASSWORD=password,
        GNAME=group,
        AUTH_DRIVER=auth_driver,
        ENABLED=True,
    )


def make_api_token(value, expiration):
    """A login token as returned in ``user.info(id).LOGIN_TOKEN``."""
    return SimpleNamespace(TOKEN=value, EXPIRATION_TIME=expiration)


def make_api_user_info(login_tokens=None):
    """A user as returned by ``user.info(id)``.

    ``login_tokens`` is a single token, a list of tokens or None (no tokens).
    """
    if login_tokens is None:
        return SimpleNamespace()
    return SimpleNamespace(LOGIN_TOKEN=login_tokens)


def make_acc_service(
    pool_users, users_info, common_password_hashes=None, pool_error=None
):
    """Build a real ACCService on top of a mocked OpenNebula API client.

    Args:
        pool_users: objects returned in ``userpool.info().USER``.
        users_info: dict of user id -> object returned by ``user.info(id)``.
        common_password_hashes: hashes that stand for the password dictionary.
    """
    provider = set_mocked_opennebula_provider()
    # The scan is run by a user of the oneadmin group
    provider.identity.group_ids = [0]
    provider.session.client.userpool.info.return_value = SimpleNamespace(
        USER=pool_users
    )
    if pool_error is not None:
        provider.session.client.userpool.info.side_effect = pool_error
    provider.session.client.user.info.side_effect = lambda user_id: users_info[user_id]
    with _mocked_provider(provider):
        acc_service = importlib.import_module(ACC_SERVICE_MODULE)
        service = acc_service.ACCService(provider)
    if common_password_hashes is not None:
        # Stands for the dictionary, which the service loads on first use
        service._common_password_hashes = set(common_password_hashes)
    return service


def user_xml(user_id=2, name=USER_NAME, password=PASSWORD_HASH, tokens=()):
    """XML of a user as the OpenNebula API returns it.

    ``tokens`` is a list of (value, expiration time) pairs.
    """
    login_tokens = "".join(
        f"<LOGIN_TOKEN><TOKEN>{value}</TOKEN>"
        f"<EXPIRATION_TIME>{expiration}</EXPIRATION_TIME><EGID>-1</EGID></LOGIN_TOKEN>"
        for value, expiration in tokens
    )
    return (
        f"<USER><ID>{user_id}</ID><GID>1</GID><GROUPS><ID>1</ID></GROUPS>"
        f"<GNAME>users</GNAME><NAME>{name}</NAME><PASSWORD>{password}</PASSWORD>"
        "<AUTH_DRIVER>core</AUTH_DRIVER><ENABLED>1</ENABLED>"
        f"{login_tokens}<TEMPLATE/></USER>"
    )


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


def _mocked_provider(provider=None):
    return mock.patch(
        "prowler.providers.common.provider.Provider.get_global_provider",
        return_value=provider or set_mocked_opennebula_provider(),
    )


def _without_password_dictionary(acc_service, common_password_hashes=None):
    # The weak password dictionary is slow to load: the tests replace it.
    return mock.patch.object(
        acc_service.ACCService,
        "_load_common_password_hashes_",
        return_value=set(common_password_hashes or ()),
    )
