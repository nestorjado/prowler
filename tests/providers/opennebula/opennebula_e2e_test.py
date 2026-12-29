"""End to end run of the provider against a fake, local OpenNebula.

Prowler is launched as a user would do it (``prowler-cli.py opennebula``),
in another process, against the XML-RPC server of
``fake_opennebula_server.py``. Nothing is mocked inside Prowler: pyone, the
services, the checks and the output files are the real ones. The data of
the fake server is invented, so this does not replace a validation against
a real OpenNebula.

These tests take around a minute: they start Prowler several times and load
the list of common passwords. They carry the "e2e" marker and are left out of
a normal run; launch them with:

    pytest tests/providers/opennebula -m e2e
"""

import csv
import glob
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from tests.providers.opennebula import fake_opennebula_server as fake

# Slow tests: they only run when asked for with "-m e2e" (see conftest.py)
pytestmark = pytest.mark.e2e

REPOSITORY_ROOT = Path(__file__).resolve().parents[3]

# Status of every finding expected from the data of the fake server:
# check -> {resource name: status}
EXPECTED_FINDINGS = {
    "acc_auth_methods": {"127.0.0.1": "MANUAL"},
    "acc_oneadmin_group": {
        "oneadmin": "PASS",
        "serveradmin": "PASS",
        "alice": "PASS",
        "bob": "FAIL",
        "carol": "PASS",
    },
    "acc_token_rotation": {
        "oneadmin": "PASS",
        "serveradmin": "PASS",
        "alice": "FAIL",
        "bob": "PASS",
        "carol": "PASS",
    },
    "acc_weak_credentials": {
        "oneadmin": "PASS",
        "serveradmin": "MANUAL",
        "alice": "FAIL",
        "bob": "PASS",
        "carol": "MANUAL",
    },
    "host_is_offline": {"node1": "PASS", "node2": "FAIL", "node3": "PASS"},
    "host_is_overloaded": {"node1": "PASS", "node2": "PASS", "node3": "FAIL"},
    "network_public_ip": {
        "private": "PASS",
        "public": "FAIL",
        "ipv6-only": "PASS",
        "ipv6-public": "FAIL",
    },
    "template_has_embedded_credentials": {
        "alpine-3.20": "PASS",
        "database": "FAIL",
        "legacy centos 6 web": "PASS",
    },
    "template_image_outdated": {
        "alpine-3.20": "PASS",
        "database": "PASS",
        "legacy centos 6 web": "FAIL",
    },
    "vm_context_insecure": {
        # The nodes of the cluster carry a token in their CONTEXT
        "vnf_0_(service_5)": "FAIL",
        "master_0_(service_5)": "FAIL",
        "worker_0_(service_5)": "FAIL",
        "db-server": "FAIL",
        "web-server": "PASS",
    },
    "oneke_service_not_running": {"Service OneKE 1.33": "PASS"},
    "oneke_control_plane_not_ha": {"Service OneKE 1.33": "FAIL"},
    "oneke_node_public_nic": {
        "master_0_(service_5)": "PASS",
        "worker_0_(service_5)": "FAIL",
    },
    "oneke_service_permissions": {"Service OneKE 1.33": "FAIL"},
}


class ProwlerRun:
    """Result of a run of Prowler against the fake server."""

    def __init__(self, process, output_directory, opennebula, endpoint):
        self.exit_code = process.returncode
        self.stdout = process.stdout
        self.stderr = process.stderr
        self.output_directory = output_directory
        self.methods_called = opennebula.methods_called
        self.endpoint = endpoint

    def output_file(self, extension):
        files = glob.glob(os.path.join(self.output_directory, f"*{extension}"))
        assert len(files) == 1, f"expected one {extension} file, found {files}"
        return files[0]

    def output_text(self, extension):
        with open(self.output_file(extension), encoding="utf-8") as file:
            return file.read()

    def findings(self):
        """Findings of the JSON-OCSF file: check -> {resource name: status}."""
        findings = {}
        for finding in json.loads(self.output_text(".ocsf.json")):
            check = finding["metadata"]["event_code"]
            resource = finding["resources"][0]["name"]
            findings.setdefault(check, {})[resource] = finding["status_code"]
        return findings


def run_prowler(
    directory,
    user=fake.AUDITOR_NAME,
    password=fake.AUDITOR_PASSWORD,
    extra_arguments=(),
    denied_methods=(),
):
    """Run ``prowler-cli.py opennebula`` against a new fake server."""
    server, opennebula, endpoint = fake.start_server(denied_methods=denied_methods)
    try:
        one_auth = directory / "one_auth"
        one_auth.write_text(f"{user}:{password}\n")
        output_directory = directory / "output"
        environment = dict(os.environ, ONE_XMLRPC=endpoint, PYTHONUTF8="1")
        environment.pop("ONE_AUTH", None)
        process = subprocess.run(
            [
                sys.executable,
                "prowler-cli.py",
                "opennebula",
                "--credentials-file",
                str(one_auth),
                "--output-formats",
                "csv",
                "json-ocsf",
                "html",
                "--output-directory",
                str(output_directory),
                "--log-level",
                "WARNING",
                *extra_arguments,
            ],
            cwd=REPOSITORY_ROOT,
            env=environment,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=300,
        )
        return ProwlerRun(process, str(output_directory), opennebula, endpoint)
    finally:
        server.shutdown()
        server.server_close()


def leaked_secrets(text):
    """Names of the secrets of the fake server that appear in ``text``.

    A fragment of eight characters of a secret counts as a leak.
    """
    return sorted(
        name
        for name, secret in fake.SECRETS.items()
        if any(
            secret[start : start + 8] in text
            for start in range(len(secret) - 7)
        )
    )


@pytest.fixture(scope="module")
def prowler_run(tmp_path_factory):
    return run_prowler(tmp_path_factory.mktemp("opennebula_e2e"))


class TestLeakedSecrets:
    # The tests below are only worth something if the search finds a leak
    def test_a_secret_or_a_fragment_of_it_is_found(self):
        token = fake.NON_EXPIRING_TOKEN

        assert leaked_secrets(f"token={token}") == ["non-expiring token"]
        assert leaked_secrets(f"User alice has a token ({token[:8]}...)") == [
            "non-expiring token"
        ]
        assert leaked_secrets(json.dumps({"password": fake.ALICE_PASSWORD_HASH})) == [
            "alice password hash"
        ]

    def test_text_without_secrets(self):
        assert leaked_secrets("User alice has 1 non-expiring API token(s) out of 2.") == []


class TestOpennebulaEndToEnd:
    def test_scan_ends_and_writes_the_output_files(self, prowler_run):
        # 3 is the exit code of Prowler when the scan ends with failed findings
        assert prowler_run.exit_code == 3, prowler_run.stderr[-2000:]
        assert "Executing 14 checks" in prowler_run.stdout
        for extension in (".csv", ".ocsf.json", ".html"):
            assert os.path.getsize(prowler_run.output_file(extension)) > 0

    def test_every_check_gives_the_expected_findings(self, prowler_run):
        assert prowler_run.findings() == EXPECTED_FINDINGS

    def test_scan_logs_no_errors(self, prowler_run):
        assert "ERROR" not in prowler_run.stderr
        assert "CRITICAL" not in prowler_run.stderr
        assert "ValidationError" not in prowler_run.stdout + prowler_run.stderr

    # RS-01: the provider only reads
    def test_only_read_methods_are_called(self, prowler_run):
        assert set(prowler_run.methods_called) <= fake.READ_ONLY_METHODS
        assert prowler_run.methods_called == sorted(fake.READ_ONLY_METHODS)

    # H009: no secret of the installation reaches the output files...
    @pytest.mark.parametrize("extension", [".csv", ".ocsf.json", ".html"])
    def test_output_file_has_no_secrets(self, prowler_run, extension):
        assert leaked_secrets(prowler_run.output_text(extension)) == []

    # ...nor the screen or the log
    def test_screen_and_log_have_no_secrets(self, prowler_run):
        assert leaked_secrets(prowler_run.stdout) == []
        assert leaked_secrets(prowler_run.stderr) == []

    def test_findings_are_reported_on_the_installation_of_the_endpoint(
        self, prowler_run
    ):
        findings = json.loads(prowler_run.output_text(".ocsf.json"))
        auth_methods = [
            finding
            for finding in findings
            if finding["metadata"]["event_code"] == "acc_auth_methods"
        ]

        assert len(auth_methods) == 1
        assert auth_methods[0]["resources"][0]["uid"] == prowler_run.endpoint
        assert auth_methods[0]["resources"][0]["type"] == "Installation"

    def test_the_resources_of_the_findings_keep_no_secret_fields(self, prowler_run):
        forbidden = {"password", "tokens", "context", "user_inputs", "template_raw"}

        for finding in json.loads(prowler_run.output_text(".ocsf.json")):
            metadata = finding["resources"][0]["data"]["metadata"]
            assert not forbidden & set(metadata), finding["metadata"]["event_code"]


class TestOpennebulaEndToEndWrongCredentials:
    def test_wrong_password_stops_the_scan_without_leaking_it(self, tmp_path):
        wrong_password = "Wr0ngPq8Zt3Lk6Mv"

        run = run_prowler(tmp_path, password=wrong_password)

        assert run.exit_code not in (0, 3)
        assert not os.path.isdir(run.output_directory) or not os.listdir(
            run.output_directory
        )
        output = run.stdout + run.stderr
        assert "couldn't be authenticated" in output
        assert wrong_password[:8] not in output
        assert wrong_password[8:] not in output


class TestOpennebulaEndToEndUnreadableResources:
    # A user without permission over the hosts: the checks of the hosts must
    # say that they could not be evaluated, instead of giving no findings.
    def test_pool_that_cannot_be_read_gives_manual_findings(self, tmp_path):
        run = run_prowler(
            tmp_path,
            denied_methods=["one.hostpool.info"],
            extra_arguments=["--service", "host", "network"],
        )

        findings = run.findings()
        assert findings["host_is_offline"] == {"127.0.0.1": "MANUAL"}
        assert findings["host_is_overloaded"] == {"127.0.0.1": "MANUAL"}
        # The other services are not affected
        assert findings["network_public_ip"] == EXPECTED_FINDINGS["network_public_ip"]
        report = run.output_text(".csv")
        assert "could not be read" in report
        assert "the hosts (OneAuthorizationException)" in report


class TestOpennebulaEndToEndUnprivilegedUser:
    # H025: OpenNebula gives an account without privileges shorter lists and
    # no error, so the report looked complete.
    def test_every_check_warns_that_the_result_may_be_incomplete(self, tmp_path):
        run = run_prowler(
            tmp_path,
            user=fake.UNPRIVILEGED_NAME,
            password=fake.UNPRIVILEGED_PASSWORD,
        )

        findings = json.loads(run.output_text(".ocsf.json"))
        notices = [
            finding
            for finding in findings
            if "does not belong to the oneadmin group (ID 0)"
            in finding["status_detail"]
        ]
        # One notice for each check, on the installation
        assert sorted(
            finding["metadata"]["event_code"] for finding in notices
        ) == sorted(EXPECTED_FINDINGS)
        assert {finding["status_code"] for finding in notices} == {"MANUAL"}
        assert {finding["resources"][0]["uid"] for finding in notices} == {
            run.endpoint
        }
        # The rest are the findings of the only user that the account sees
        others = sorted(
            (
                finding["metadata"]["event_code"],
                finding["resources"][0]["name"],
                finding["status_code"],
            )
            for finding in findings
            if finding not in notices
        )
        assert others == [
            ("acc_auth_methods", "127.0.0.1", "PASS"),
            ("acc_oneadmin_group", "carol", "PASS"),
            ("acc_token_rotation", "carol", "PASS"),
            ("acc_weak_credentials", "carol", "MANUAL"),
        ]
        # Nothing failed to be read
        assert "could not be read" not in run.output_text(".csv")
        assert "ERROR" not in run.stderr
        assert set(run.methods_called) <= fake.READ_ONLY_METHODS
        for text in (run.output_text(".ocsf.json"), run.stdout, run.stderr):
            assert leaked_secrets(text) == []


class TestOpennebulaEndToEndMutelist:
    # H006: a --mutelist-file was accepted but muted nothing
    def test_mutelist_file_mutes_only_the_listed_finding(self, tmp_path):
        mutelist_file = tmp_path / "mutelist.yaml"
        mutelist_file.write_text(
            "Mutelist:\n"
            "  Accounts:\n"
            f'    "{fake.AUDITOR_NAME}":\n'
            "      Checks:\n"
            '        "host_is_offline":\n'
            '          Regions: ["*"]\n'
            '          Resources: ["node2"]\n'
        )

        run = run_prowler(
            tmp_path,
            extra_arguments=[
                "--service",
                "host",
                "--mutelist-file",
                str(mutelist_file),
            ],
        )

        with open(run.output_file(".csv"), encoding="utf-8", newline="") as file:
            rows = list(csv.DictReader(file, delimiter=";"))
        muted = [
            (row["CHECK_ID"], row["RESOURCE_NAME"], row["STATUS"])
            for row in rows
            if row["MUTED"] == "True"
        ]
        assert muted == [("host_is_offline", "node2", "FAIL")]
        assert len(rows) == 6
