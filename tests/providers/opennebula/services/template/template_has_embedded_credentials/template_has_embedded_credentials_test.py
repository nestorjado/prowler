from tests.providers.opennebula.opennebula_fixtures import (
    leaked_fragments,
    run_check,
    serialize_report,
)
from tests.providers.opennebula.services.template.conftest import (
    CONTEXT_PASSWORD,
    CONTEXT_WITH_SECRET,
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


class TestTemplateHasEmbeddedCredentials:
    # H009: no secret of the CONTEXT may reach the serialized report.
    def test_report_does_not_leak_context_secrets(self):
        template = make_template(context=CONTEXT_WITH_SECRET, user_inputs=USER_INPUTS)

        result = run_check(MODULE, CLASS, CLIENT, make_template_client([template]))

        assert len(result) == 1
        serialized_report = serialize_report(result[0])
        assert TEMPLATE_NAME in serialized_report
        assert leaked_fragments(serialized_report, SECRETS) == []
        assert sorted(result[0].resource) == ["gname", "id", "name", "os", "uname"]
