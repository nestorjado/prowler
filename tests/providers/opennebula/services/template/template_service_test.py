from tests.providers.opennebula.opennebula_fixtures import (
    leaked_fragments,
    parse_api_xml,
)
from tests.providers.opennebula.services.template.conftest import (
    CONTEXT_PASSWORD,
    CONTEXT_WITH_SECRET,
    TEMPLATE_NAME,
    USER_INPUT_DEFAULT,
    USER_INPUTS,
    make_api_template,
    make_template,
    make_template_service,
    template_xml,
)

SECRETS = [CONTEXT_PASSWORD, USER_INPUT_DEFAULT]


def make_template_service_from_xml(*templates_xml):
    template_pool = parse_api_xml(
        f"<VMTEMPLATE_POOL>{''.join(templates_xml)}</VMTEMPLATE_POOL>"
    )
    return make_template_service(template_pool.VMTEMPLATE)


class TestTemplateService:
    def test_get_templates(self):
        template_service = make_template_service(
            [
                make_api_template(
                    {
                        "CONTEXT": CONTEXT_WITH_SECRET,
                        "USER_INPUTS": USER_INPUTS,
                        "OS": {"ARCH": "x86_64"},
                    }
                )
            ]
        )

        assert len(template_service.templates) == 1
        template = template_service.templates[0]
        assert template.id == "7"
        assert template.name == TEMPLATE_NAME
        assert template.uname == "alice"
        assert template.gname == "users"
        assert template.context == CONTEXT_WITH_SECRET
        assert template.user_inputs == USER_INPUTS
        assert template.os == {"ARCH": "x86_64"}

    def test_get_templates_without_context(self):
        template_service = make_template_service([make_api_template({})])

        assert len(template_service.templates) == 1
        assert template_service.templates[0].context == {}
        assert template_service.templates[0].os == {}

    # H009: the CONTEXT stays available to the checks...
    def test_template_keeps_context_for_the_checks(self):
        template = make_template(context=CONTEXT_WITH_SECRET, user_inputs=USER_INPUTS)

        assert template.context["PASSWORD"] == CONTEXT_PASSWORD
        assert template.template_raw["CONTEXT"]["PASSWORD"] == CONTEXT_PASSWORD

    # ...but is left out of everything that can end up in a report or a log.
    def test_template_dict_excludes_secrets(self):
        template = make_template(
            context=CONTEXT_WITH_SECRET, user_inputs=USER_INPUTS, os={"ARCH": "x86_64"}
        )

        assert sorted(template.dict()) == ["gname", "id", "name", "os", "uname"]
        assert sorted(template.model_dump()) == sorted(template.dict())

    def test_template_text_representations_exclude_secrets(self):
        template = make_template(context=CONTEXT_WITH_SECRET, user_inputs=USER_INPUTS)

        for text in (repr(template), str(template), template.model_dump_json()):
            assert TEMPLATE_NAME in text
            assert leaked_fragments(text, SECRETS) == []

    # H017: pyone returns the ID as a number and the template as a dict.
    def test_get_templates_from_api_xml(self):
        template_service = make_template_service_from_xml(
            template_xml(
                context=CONTEXT_WITH_SECRET,
                os={"ARCH": "x86_64"},
                user_inputs=USER_INPUTS,
            )
        )

        assert len(template_service.templates) == 1
        template = template_service.templates[0]
        assert template.id == "7"
        assert template.name == TEMPLATE_NAME
        assert template.uname == "alice"
        assert template.gname == "users"
        assert template.context == CONTEXT_WITH_SECRET
        assert template.user_inputs == USER_INPUTS
        assert template.os == {"ARCH": "x86_64"}

    def test_template_without_sections_from_api_xml(self):
        template_service = make_template_service_from_xml(template_xml())

        assert len(template_service.templates) == 1
        assert template_service.templates[0].context == {}
        assert template_service.templates[0].user_inputs == {}
        assert template_service.templates[0].os == {}

    # An empty section is parsed as None: it must not make the service lose
    # this template and the ones that follow it.
    def test_template_with_empty_sections_from_api_xml(self):
        template_service = make_template_service_from_xml(
            template_xml(context={}, os={}, user_inputs={}, template_id=7, name="a"),
            template_xml(context=CONTEXT_WITH_SECRET, template_id=8, name="b"),
        )

        assert [template.name for template in template_service.templates] == [
            "a",
            "b",
        ]
        assert template_service.templates[0].context == {}
        assert template_service.templates[0].user_inputs == {}
        assert template_service.templates[0].os == {}

    def test_template_id_as_number_or_text(self):
        assert make_template(template_id=7).id == "7"
        assert make_template(template_id="7").id == "7"
