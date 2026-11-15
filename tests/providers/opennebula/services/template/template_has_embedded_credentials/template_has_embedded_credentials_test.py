from tests.providers.opennebula.opennebula_fixtures import (
    leaked_fragments,
    run_check,
    serialize_report,
)
from tests.providers.opennebula.services.template.conftest import (
    CONTEXT_PASSWORD,
    CONTEXT_WITH_SECRET,
    CONTEXT_WITHOUT_SECRET,
    TEMPLATE_NAME,
    USER_INPUT_DEFAULT,
    USER_INPUTS,
    make_template,
    make_template_client,
)

MODULE = "prowler.providers.opennebula.services.template.template_has_embedded_credentials.template_has_embedded_credentials"
CLASS = "template_has_embedded_credentials"
CLIENT = "template_client"

SECRETS = [CONTEXT_PASSWORD, USER_INPUT_DEFAULT]


def run_with_templates(templates):
    return run_check(MODULE, CLASS, CLIENT, make_template_client(templates))


class TestTemplateHasEmbeddedCredentials:
    def test_no_templates(self):
        result = run_with_templates([])

        assert len(result) == 0

    def test_template_without_context_pass(self):
        result = run_with_templates([make_template(context={})])

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert TEMPLATE_NAME in result[0].status_extended
        assert result[0].resource_name == TEMPLATE_NAME
        assert result[0].resource_id == "7"

    def test_context_with_variable_references_pass(self):
        # Values taken from a variable ($USER[...]) are not embedded secrets
        result = run_with_templates([make_template(context=CONTEXT_WITHOUT_SECRET)])

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_context_with_empty_sensitive_value_pass(self):
        result = run_with_templates([make_template(context={"PASSWORD": ""})])

        assert result[0].status == "PASS"

    def test_context_with_embedded_password_fail(self):
        result = run_with_templates([make_template(context=CONTEXT_WITH_SECRET)])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert TEMPLATE_NAME in result[0].status_extended
        assert "PASSWORD" in result[0].status_extended

    def test_context_with_several_embedded_secrets_fail(self):
        result = run_with_templates(
            [
                make_template(
                    context={
                        "SSH_PRIVATE_KEY": CONTEXT_PASSWORD,
                        "AWS_SECRET_ACCESS_KEY": CONTEXT_PASSWORD,
                        "PASSWORD": "$USER[PASSWORD]",
                    }
                )
            ]
        )

        assert result[0].status == "FAIL"
        assert "SSH_PRIVATE_KEY" in result[0].status_extended
        assert "AWS_SECRET_ACCESS_KEY" in result[0].status_extended
        assert "PASSWORD," not in result[0].status_extended

    def test_one_finding_per_template(self):
        result = run_with_templates(
            [
                make_template(name="a", template_id="1", context=CONTEXT_WITH_SECRET),
                make_template(
                    name="b", template_id="2", context=CONTEXT_WITHOUT_SECRET
                ),
            ]
        )

        assert [finding.status for finding in result] == ["FAIL", "PASS"]
        assert [finding.resource_name for finding in result] == ["a", "b"]

    # H009: no secret of the CONTEXT may reach the serialized report.
    def test_report_does_not_leak_context_secrets(self):
        template = make_template(context=CONTEXT_WITH_SECRET, user_inputs=USER_INPUTS)

        result = run_with_templates([template])

        assert len(result) == 1
        serialized_report = serialize_report(result[0])
        assert TEMPLATE_NAME in serialized_report
        assert leaked_fragments(serialized_report, SECRETS) == []
        assert sorted(result[0].resource) == ["gname", "id", "name", "os", "uname"]


class TestTemplateHasEmbeddedCredentialsSharedKeys:
    # The check had its own list of five keys, different from the one of the VMs
    def test_keys_of_the_vm_check_fail(self):
        result = run_with_templates(
            [make_template(context={"DB_PASSWORD": CONTEXT_PASSWORD})]
        )

        assert result[0].status == "FAIL"
        assert "DB_PASSWORD" in result[0].status_extended
        assert CONTEXT_PASSWORD not in result[0].status_extended

    def test_token_fail(self):
        result = run_with_templates(
            [make_template(context={"ONEAPP_K8S_TOKEN": CONTEXT_PASSWORD})]
        )

        assert result[0].status == "FAIL"
        assert "ONEAPP_K8S_TOKEN" in result[0].status_extended

    def test_onegate_token_switch_pass(self):
        result = run_with_templates([make_template(context={"TOKEN": "YES"})])

        assert result[0].status == "PASS"

    def test_value_that_is_not_text_does_not_break_the_check(self):
        result = run_with_templates(
            [make_template(context={"PASSWORD": {"NESTED": "x"}})]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"


class TestTemplateHasEmbeddedCredentialsMessage:
    # The keys are found by the words of their names, so the finding is a
    # possible secret: the message says so, names the keys, never the values.
    def test_message_says_possible_secret_and_names_the_keys(self):
        result = run_with_templates(
            [
                make_template(
                    context={"PASSWORD": CONTEXT_PASSWORD, "API_TOKEN": CONTEXT_PASSWORD}
                )
            ]
        )

        message = result[0].status_extended
        assert result[0].status == "FAIL"
        assert "possible secret" in message
        assert "PASSWORD" in message
        assert "API_TOKEN" in message
        assert leaked_fragments(message, [CONTEXT_PASSWORD]) == []
