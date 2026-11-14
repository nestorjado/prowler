from tests.providers.opennebula.opennebula_fixtures import leaked_fragments
from tests.providers.opennebula.services.template.conftest import (
    CONTEXT_PASSWORD,
    CONTEXT_WITH_SECRET,
    TEMPLATE_NAME,
    USER_INPUT_DEFAULT,
    USER_INPUTS,
    make_api_template,
    make_template,
    make_template_service,
)

SECRETS = [CONTEXT_PASSWORD, USER_INPUT_DEFAULT]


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
