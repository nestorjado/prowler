from tests.providers.opennebula.opennebula_fixtures import (
    leaked_fragments,
    run_check,
    serialize_report,
)
from tests.providers.opennebula.services.vm.conftest import (
    CONTEXT_SECRET,
    CONTEXT_WITH_SECRET,
    CONTEXT_WITHOUT_SECRET,
    VM_NAME,
    make_vm,
    make_vm_client,
)

MODULE = (
    "prowler.providers.opennebula.services.vm.vm_context_insecure.vm_context_insecure"
)
CLASS = "vm_context_insecure"
CLIENT = "vm_client"


def run_with_vms(vms):
    return run_check(MODULE, CLASS, CLIENT, make_vm_client(vms))


class TestVmContextInsecure:
    def test_no_vms(self):
        result = run_with_vms([])

        assert len(result) == 0

    def test_vm_without_context_pass(self):
        result = run_with_vms([make_vm(context={})])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert VM_NAME in result[0].status_extended
        assert result[0].resource_name == VM_NAME
        assert result[0].resource_id == "42"

    def test_context_with_variable_references_pass(self):
        # Values taken from a variable ($DB_PASSWORD) are not embedded secrets
        result = run_with_vms([make_vm(context=CONTEXT_WITHOUT_SECRET)])

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_context_with_empty_sensitive_value_pass(self):
        result = run_with_vms([make_vm(context={"API_KEY": ""})])

        assert result[0].status == "PASS"

    def test_context_with_embedded_secret_fail(self):
        result = run_with_vms([make_vm(context=CONTEXT_WITH_SECRET)])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert VM_NAME in result[0].status_extended
        assert "DB_PASSWORD" in result[0].status_extended

    def test_context_with_several_embedded_secrets_fail(self):
        result = run_with_vms(
            [
                make_vm(
                    context={
                        "SSH_PRIVATE_KEY": CONTEXT_SECRET,
                        "API_KEY": CONTEXT_SECRET,
                        "SECRET_KEY": "$SECRET_KEY",
                    }
                )
            ]
        )

        assert result[0].status == "FAIL"
        assert "SSH_PRIVATE_KEY" in result[0].status_extended
        assert "API_KEY" in result[0].status_extended
        assert "SECRET_KEY" not in result[0].status_extended

    def test_one_finding_per_vm(self):
        result = run_with_vms(
            [
                make_vm(name="a", vm_id="1", context=CONTEXT_WITH_SECRET),
                make_vm(name="b", vm_id="2", context=CONTEXT_WITHOUT_SECRET),
            ]
        )

        assert [finding.status for finding in result] == ["FAIL", "PASS"]
        assert [finding.resource_name for finding in result] == ["a", "b"]

    # H009: no secret of the CONTEXT may reach the serialized report.
    def test_report_does_not_leak_context_secrets(self):
        vm = make_vm(context=CONTEXT_WITH_SECRET)

        result = run_with_vms([vm])

        assert len(result) == 1
        serialized_report = serialize_report(result[0])
        assert VM_NAME in serialized_report
        assert leaked_fragments(serialized_report, [CONTEXT_SECRET]) == []
        assert sorted(result[0].resource) == ["gname", "id", "name", "state", "uname"]


class TestVMContextInsecureSharedKeys:
    # The check had its own list of four keys, without PASSWORD
    def test_password_fail(self):
        result = run_with_vms([make_vm(context={"PASSWORD": CONTEXT_SECRET})])

        assert result[0].status == "FAIL"
        assert "PASSWORD" in result[0].status_extended
        assert CONTEXT_SECRET not in result[0].status_extended

    def test_token_fail(self):
        result = run_with_vms([make_vm(context={"ONEKE_JOIN_TOKEN": CONTEXT_SECRET})])

        assert result[0].status == "FAIL"
        assert "ONEKE_JOIN_TOKEN" in result[0].status_extended

    def test_private_key_and_kubeconfig_fail(self):
        result = run_with_vms(
            [
                make_vm(
                    context={
                        "TLS_PRIVATE_KEY": CONTEXT_SECRET,
                        "ONEKE_KUBECONFIG": CONTEXT_SECRET,
                    }
                )
            ]
        )

        assert result[0].status == "FAIL"
        assert "TLS_PRIVATE_KEY" in result[0].status_extended
        assert "ONEKE_KUBECONFIG" in result[0].status_extended

    def test_onegate_token_switch_pass(self):
        result = run_with_vms([make_vm(context={"TOKEN": "YES", "NETWORK": "YES"})])

        assert result[0].status == "PASS"

    def test_value_that_is_not_text_does_not_break_the_check(self):
        result = run_with_vms([make_vm(context={"API_KEY": {"NESTED": "x"}})])

        assert len(result) == 1
        assert result[0].status == "FAIL"


class TestVMContextInsecureMessage:
    # The keys are found by the words of their names, so the finding is a
    # possible secret: the message says so, names the keys, never the values.
    def test_message_says_possible_secret_and_names_the_keys(self):
        result = run_with_vms(
            [make_vm(context={"DB_PASSWORD": CONTEXT_SECRET, "API_TOKEN": CONTEXT_SECRET})]
        )

        message = result[0].status_extended
        assert result[0].status == "FAIL"
        assert "possible secret" in message
        assert "DB_PASSWORD" in message
        assert "API_TOKEN" in message
        assert leaked_fragments(message, [CONTEXT_SECRET]) == []
