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


class TestOpennebulaProviderSetupSession:
    def test_setup_session(self, tmp_path):
        credentials_file = tmp_path / "credentials.ini"
        credentials_file.write_text(
            "[opennebula]\n"
            f"endpoint = {OPENNEBULA_ENDPOINT}\n"
            f"username = {OPENNEBULA_USERNAME}\n"
            f"auth_token = {AUTH_TOKEN}\n"
        )

        session = OpennebulaProvider.setup_session(str(credentials_file))

        assert session.endpoint == OPENNEBULA_ENDPOINT
        assert session.username == OPENNEBULA_USERNAME
        assert session.auth_token == AUTH_TOKEN

    def test_setup_session_missing_file(self, tmp_path):
        with pytest.raises(OpennebulaCredentialsError):
            OpennebulaProvider.setup_session(str(tmp_path / "missing.ini"))

    # H009: a file in the one_auth format (user:password) is not a valid INI
    # file, and the parser error quotes the offending line.
    def test_setup_session_error_does_not_leak_credentials(self, tmp_path):
        credentials_file = tmp_path / "one_auth"
        credentials_file.write_text(f"{OPENNEBULA_USERNAME}:{AUTH_TOKEN}\n")

        with pytest.raises(OpennebulaCredentialsError) as error:
            OpennebulaProvider.setup_session(str(credentials_file))

        assert leaked_fragments(str(error.value), [AUTH_TOKEN]) == []
        assert leaked_fragments(repr(error.value), [AUTH_TOKEN]) == []

    def test_session_repr_does_not_leak_auth_token(self):
        session = OpennebulaSession(
            client=None,
            endpoint=OPENNEBULA_ENDPOINT,
            username=OPENNEBULA_USERNAME,
            auth_token=AUTH_TOKEN,
        )

        assert OPENNEBULA_USERNAME in repr(session)
        assert leaked_fragments(repr(session), [AUTH_TOKEN]) == []
