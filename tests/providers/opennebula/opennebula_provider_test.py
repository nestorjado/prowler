import pytest

from prowler.providers.opennebula.exceptions.exceptions import (
    OpennebulaCredentialsError,
)
from prowler.providers.opennebula.models import OpennebulaSession
from prowler.providers.opennebula.opennebula_provider import OpennebulaProvider
from tests.providers.opennebula.opennebula_fixtures import (
    OPENNEBULA_ENDPOINT,
    OPENNEBULA_USERNAME,
    leaked_fragments,
)

# Recognizable test secret, so a fragment cannot appear by coincidence.
AUTH_TOKEN = "Tq4Zx8Wn2Kj6Vb0P"

INI_CREDENTIALS = (
    "[opennebula]\n"
    f"endpoint = {OPENNEBULA_ENDPOINT}\n"
    f"username = {OPENNEBULA_USERNAME}\n"
    f"auth_token = {AUTH_TOKEN}\n"
)
ONE_AUTH_CREDENTIALS = f"{OPENNEBULA_USERNAME}:{AUTH_TOKEN}\n"
DEFAULT_ENDPOINT = "http://localhost:2633/RPC2"


def set_home(monkeypatch, path):
    """Make ``~`` point to ``path`` (HOME on Linux, USERPROFILE on Windows)."""
    monkeypatch.setenv("HOME", str(path))
    monkeypatch.setenv("USERPROFILE", str(path))


class TestOpennebulaProviderSetupSession:
    def test_setup_session(self, tmp_path):
        credentials_file = tmp_path / "credentials.ini"
        credentials_file.write_text(INI_CREDENTIALS)

        session = OpennebulaProvider.setup_session(str(credentials_file))

        assert session.endpoint == OPENNEBULA_ENDPOINT
        assert session.username == OPENNEBULA_USERNAME
        assert session.auth_token == AUTH_TOKEN

    def test_setup_session_missing_file(self, tmp_path):
        with pytest.raises(OpennebulaCredentialsError):
            OpennebulaProvider.setup_session(str(tmp_path / "missing.ini"))

    # H009: the parser errors quote the offending line of the file.
    def test_setup_session_error_does_not_leak_credentials(self, tmp_path):
        credentials_file = tmp_path / "credentials.ini"
        credentials_file.write_text(
            f"[opennebula]\nusername = {OPENNEBULA_USERNAME}\n{AUTH_TOKEN}\n"
        )

        with pytest.raises(OpennebulaCredentialsError) as error:
            OpennebulaProvider.setup_session(str(credentials_file))

        assert leaked_fragments(str(error.value), [AUTH_TOKEN]) == []
        assert leaked_fragments(repr(error.value), [AUTH_TOKEN]) == []

    def test_setup_session_ini_file_without_a_key(self, tmp_path):
        credentials_file = tmp_path / "credentials.ini"
        credentials_file.write_text(
            f"[opennebula]\nusername = {OPENNEBULA_USERNAME}\n"
            f"auth_token = {AUTH_TOKEN}\n"
        )

        with pytest.raises(OpennebulaCredentialsError) as error:
            OpennebulaProvider.setup_session(str(credentials_file))

        assert leaked_fragments(str(error.value), [AUTH_TOKEN]) == []

    def test_setup_session_one_auth_without_separator(self, tmp_path):
        credentials_file = tmp_path / "one_auth"
        credentials_file.write_text(f"{AUTH_TOKEN}\n")

        with pytest.raises(OpennebulaCredentialsError) as error:
            OpennebulaProvider.setup_session(str(credentials_file))

        assert leaked_fragments(str(error.value), [AUTH_TOKEN]) == []
        assert leaked_fragments(repr(error.value), [AUTH_TOKEN]) == []

    def test_setup_session_empty_file(self, tmp_path):
        credentials_file = tmp_path / "one_auth"
        credentials_file.write_text("\n")

        with pytest.raises(OpennebulaCredentialsError):
            OpennebulaProvider.setup_session(str(credentials_file))

    # H020: one_auth is the credentials file of the OpenNebula tools, a single
    # line with username:password (or username:token).
    def test_setup_session_one_auth_file(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ONE_XMLRPC", OPENNEBULA_ENDPOINT)
        credentials_file = tmp_path / "one_auth"
        credentials_file.write_text(ONE_AUTH_CREDENTIALS)

        session = OpennebulaProvider.setup_session(str(credentials_file))

        assert session.endpoint == OPENNEBULA_ENDPOINT
        assert session.username == OPENNEBULA_USERNAME
        assert session.auth_token == AUTH_TOKEN

    def test_setup_session_one_auth_default_endpoint(self, tmp_path, monkeypatch):
        monkeypatch.delenv("ONE_XMLRPC", raising=False)
        credentials_file = tmp_path / "one_auth"
        # Without the final newline
        credentials_file.write_text(ONE_AUTH_CREDENTIALS.strip())

        session = OpennebulaProvider.setup_session(str(credentials_file))

        assert session.endpoint == DEFAULT_ENDPOINT
        assert session.auth_token == AUTH_TOKEN

    def test_setup_session_one_auth_secret_with_colons(self, tmp_path, monkeypatch):
        monkeypatch.delenv("ONE_XMLRPC", raising=False)
        credentials_file = tmp_path / "one_auth"
        credentials_file.write_text(f"{OPENNEBULA_USERNAME}:{AUTH_TOKEN}:x:y\n")

        session = OpennebulaProvider.setup_session(str(credentials_file))

        assert session.username == OPENNEBULA_USERNAME
        assert session.auth_token == f"{AUTH_TOKEN}:x:y"

    # H020: the default path (~/.one/one_auth) was passed to the parser as is.
    def test_setup_session_expands_home(self, tmp_path, monkeypatch):
        monkeypatch.delenv("ONE_XMLRPC", raising=False)
        set_home(monkeypatch, tmp_path)
        (tmp_path / ".one").mkdir()
        (tmp_path / ".one" / "one_auth").write_text(ONE_AUTH_CREDENTIALS)

        session = OpennebulaProvider.setup_session("~/.one/one_auth")

        assert session.username == OPENNEBULA_USERNAME

    def test_setup_session_default_file_is_one_auth_variable(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.delenv("ONE_XMLRPC", raising=False)
        credentials_file = tmp_path / "another_auth"
        credentials_file.write_text(ONE_AUTH_CREDENTIALS)
        monkeypatch.setenv("ONE_AUTH", str(credentials_file))

        session = OpennebulaProvider.setup_session(None)

        assert session.username == OPENNEBULA_USERNAME

    def test_setup_session_default_file_is_home_one_auth(self, tmp_path, monkeypatch):
        monkeypatch.delenv("ONE_XMLRPC", raising=False)
        monkeypatch.delenv("ONE_AUTH", raising=False)
        set_home(monkeypatch, tmp_path)
        (tmp_path / ".one").mkdir()
        (tmp_path / ".one" / "one_auth").write_text(ONE_AUTH_CREDENTIALS)

        session = OpennebulaProvider.setup_session()

        assert session.username == OPENNEBULA_USERNAME

    def test_setup_session_explicit_file_wins_over_one_auth_variable(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("ONE_AUTH", str(tmp_path / "missing_auth"))
        credentials_file = tmp_path / "credentials.ini"
        credentials_file.write_text(INI_CREDENTIALS)

        session = OpennebulaProvider.setup_session(str(credentials_file))

        assert session.username == OPENNEBULA_USERNAME

    def test_setup_session_ini_file_ignores_one_xmlrpc(self, tmp_path, monkeypatch):
        monkeypatch.setenv("ONE_XMLRPC", "http://other.test:2633/RPC2")
        credentials_file = tmp_path / "credentials.ini"
        credentials_file.write_text(INI_CREDENTIALS)

        session = OpennebulaProvider.setup_session(str(credentials_file))

        assert session.endpoint == OPENNEBULA_ENDPOINT

    def test_session_repr_does_not_leak_auth_token(self):
        session = OpennebulaSession(
            client=None,
            endpoint=OPENNEBULA_ENDPOINT,
            username=OPENNEBULA_USERNAME,
            auth_token=AUTH_TOKEN,
        )

        assert OPENNEBULA_USERNAME in repr(session)
        assert leaked_fragments(repr(session), [AUTH_TOKEN]) == []
