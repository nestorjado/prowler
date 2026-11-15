from unittest import mock

from prowler.providers.opennebula.models import OpennebulaIdentity
from prowler.providers.opennebula.opennebula_provider import OpennebulaProvider
from tests.providers.opennebula.opennebula_fixtures import OPENNEBULA_USERNAME

CONFIG_FILE_CONTENT = (
    "aws:\n"
    "  max_unused_access_keys_days: 45\n"
    "opennebula:\n"
    "  host_cpu_usage_threshold: 0.75\n"
    "  oneke_min_master_nodes: 5\n"
)


def make_provider(config_file=None):
    """A real provider that does not connect to any OpenNebula."""
    identity = OpennebulaIdentity(
        user_id="2", user_name=OPENNEBULA_USERNAME, group_id="1", group_name="users"
    )
    with (
        mock.patch.object(OpennebulaProvider, "setup_session"),
        mock.patch.object(OpennebulaProvider, "test_connection"),
        mock.patch.object(OpennebulaProvider, "set_identity", return_value=identity),
        mock.patch(
            "prowler.providers.common.provider.Provider.set_global_provider"
        ),
    ):
        return OpennebulaProvider(config_file=config_file)


class TestOpennebulaProviderAuditConfig:
    # The provider passed itself, instead of its name, to the function that
    # reads the configuration file: its section was never found.
    def test_audit_config_is_the_opennebula_section(self, tmp_path):
        config_file = tmp_path / "config.yaml"
        config_file.write_text(CONFIG_FILE_CONTENT)

        provider = make_provider(str(config_file))

        assert provider.audit_config == {
            "host_cpu_usage_threshold": 0.75,
            "oneke_min_master_nodes": 5,
        }

    def test_audit_config_without_opennebula_section(self, tmp_path):
        config_file = tmp_path / "config.yaml"
        config_file.write_text("aws:\n  max_unused_access_keys_days: 45\n")

        provider = make_provider(str(config_file))

        assert provider.audit_config == {}

    # Without a configuration file the attribute was never set, and reading
    # it raised AttributeError.
    def test_audit_config_without_file(self):
        provider = make_provider()

        assert provider.audit_config == {}

    def test_audit_config_with_missing_file(self, tmp_path):
        provider = make_provider(str(tmp_path / "missing.yaml"))

        assert provider.audit_config == {}
