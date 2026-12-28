from types import SimpleNamespace
from unittest import mock

from prowler.lib.check.check import execute
from prowler.providers.opennebula.models import OpennebulaIdentity
from prowler.providers.opennebula.opennebula_provider import OpennebulaProvider
from tests.providers.opennebula.opennebula_fixtures import run_check
from tests.providers.opennebula.services.host.conftest import (
    make_host,
    make_host_client,
)

CHECK = "host_is_offline"
CHECK_MODULE = f"prowler.providers.opennebula.services.host.{CHECK}.{CHECK}"

USER_NAME = "auditor"


def make_mutelist_content(
    account="*", check=CHECK, regions=("*",), resources=("*",), **optional_fields
):
    return {
        "Accounts": {
            account: {
                "Checks": {
                    check: {
                        "Regions": list(regions),
                        "Resources": list(resources),
                        **optional_fields,
                    }
                }
            }
        }
    }


def make_provider(mutelist_content=None, mutelist_path=None):
    """A real provider, with its real mutelist, without any connection."""
    identity = OpennebulaIdentity(
        user_id="2", user_name=USER_NAME, group_id="1", group_name="users"
    )
    with (
        mock.patch.object(OpennebulaProvider, "setup_session"),
        mock.patch.object(OpennebulaProvider, "test_connection"),
        mock.patch.object(OpennebulaProvider, "set_identity", return_value=identity),
        mock.patch("prowler.providers.common.provider.Provider.set_global_provider"),
    ):
        return OpennebulaProvider(
            mutelist_content=mutelist_content, mutelist_path=mutelist_path
        )


def make_findings(*host_names):
    """Real FAIL findings of host_is_offline, one for each host."""
    hosts = [make_host(name=name, state="3", online=False) for name in host_names]
    return run_check(CHECK_MODULE, CHECK, "host_client", make_host_client(hosts))


def is_muted(mutelist_content, host_name="node1"):
    # The core of Prowler calls it like this for the providers of its package
    # that have no branch of their own: with the finding and nothing else
    (finding,) = make_findings(host_name)
    return make_provider(mutelist_content).mutelist.is_finding_muted(finding=finding)


class TestOpennebulaMutelist:
    def test_finding_muted_by_check_and_resource(self):
        assert is_muted(make_mutelist_content(resources=["node1"])) is True

    # The account is the name of the user of the scan (ACCOUNT_NAME in the CSV)
    def test_finding_muted_by_account(self):
        assert is_muted(make_mutelist_content(account=USER_NAME)) is True

    def test_other_account_is_not_muted(self):
        assert is_muted(make_mutelist_content(account="another")) is False

    def test_other_resource_is_not_muted(self):
        assert is_muted(make_mutelist_content(resources=["node2"])) is False

    def test_other_check_is_not_muted(self):
        assert is_muted(make_mutelist_content(check="host_is_overloaded")) is False

    # OpenNebula has no regions: the reports show "global"
    def test_region_is_global(self):
        assert is_muted(make_mutelist_content(regions=["global"])) is True
        assert is_muted(make_mutelist_content(regions=["eu-west-1"])) is False

    def test_excepted_resource_is_not_muted(self):
        content = make_mutelist_content(Exceptions={"Resources": ["node1"]})

        assert is_muted(content, "node1") is False
        assert is_muted(content, "node2") is True

    def test_excepted_account_is_not_muted(self):
        content = make_mutelist_content(Exceptions={"Accounts": [USER_NAME]})

        assert is_muted(content) is False

    def test_empty_mutelist_mutes_nothing(self):
        assert is_muted({}) is False

    def test_mutelist_file(self, tmp_path):
        mutelist_file = tmp_path / "mutelist.yaml"
        mutelist_file.write_text(
            "Mutelist:\n"
            "  Accounts:\n"
            f'    "{USER_NAME}":\n'
            "      Checks:\n"
            f'        "{CHECK}":\n'
            '          Regions: ["*"]\n'
            '          Resources: ["node1"]\n'
        )
        (finding,) = make_findings("node1")

        provider = make_provider(mutelist_path=str(mutelist_file))

        assert provider.mutelist.is_finding_muted(finding=finding) is True

    # The function of the core that runs every check, not a copy of its call
    def test_core_mutes_only_the_listed_resource(self):
        findings = make_findings("node1", "node2")
        check = SimpleNamespace(CheckID=CHECK, execute=lambda: findings)
        provider = make_provider(make_mutelist_content(resources=["node1"]))

        result = execute(check, provider, None)

        assert {f.resource_name: f.muted for f in result} == {
            "node1": True,
            "node2": False,
        }
        # Muting does not change the result of the check
        assert {f.status for f in result} == {"FAIL"}
