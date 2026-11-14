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

MODULE = "prowler.providers.opennebula.services.template.template_image_outdated.template_image_outdated"
CLASS = "template_image_outdated"
CLIENT = "template_client"

SECRETS = [CONTEXT_PASSWORD, USER_INPUT_DEFAULT]


def run_with_templates(templates):
    return run_check(MODULE, CLASS, CLIENT, make_template_client(templates))


class TestTemplateImageOutdated:
    def test_no_templates(self):
        result = run_with_templates([])

        assert len(result) == 0

    def test_current_os_pass(self):
        result = run_with_templates(
            [make_template(name="web-server", os={"ARCH": "x86_64"})]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert "web-server" in result[0].status_extended
        assert result[0].resource_name == "web-server"
        assert result[0].resource_id == "7"

    def test_template_without_os_pass(self):
        result = run_with_templates([make_template(name="web-server", os={})])

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_outdated_os_in_os_section_fail(self):
        result = run_with_templates(
            [make_template(name="web-server", os={"KERNEL_CMD": "CentOS 6 legacy"})]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "web-server" in result[0].status_extended
        assert "CentOS 6 legacy" in result[0].status_extended

    def test_outdated_os_in_template_name_fail(self):
        result = run_with_templates([make_template(name="Ubuntu 16.04 base", os={})])

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert "Ubuntu 16.04 base" in result[0].status_extended

    def test_one_finding_per_template(self):
        result = run_with_templates(
            [
                make_template(name="debian8-old", template_id="1"),
                make_template(name="debian13", template_id="2"),
            ]
        )

        assert [finding.status for finding in result] == ["FAIL", "PASS"]
        assert [finding.resource_name for finding in result] == [
            "debian8-old",
            "debian13",
        ]

    # H009: no secret of the CONTEXT may reach the serialized report.
    def test_report_does_not_leak_context_secrets(self):
        template = make_template(context=CONTEXT_WITH_SECRET, user_inputs=USER_INPUTS)

        result = run_with_templates([template])

        assert len(result) == 1
        serialized_report = serialize_report(result[0])
        assert TEMPLATE_NAME in serialized_report
        assert leaked_fragments(serialized_report, SECRETS) == []
        assert sorted(result[0].resource) == ["gname", "id", "name", "os", "uname"]
