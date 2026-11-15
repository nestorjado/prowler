import logging

import pytest
from pydantic import BaseModel, ValidationError

from prowler.providers.opennebula.lib.service.service import (
    ApiText,
    describe_error,
    installation_from_endpoint,
)
from tests.providers.opennebula.opennebula_fixtures import (
    OPENNEBULA_ENDPOINT,
    leaked_fragments,
)
from tests.providers.opennebula.services.template.conftest import (
    CONTEXT_PASSWORD,
    make_api_template,
    make_template_service,
)

# Recognizable test secret, so a fragment cannot appear by coincidence.
SECRET = "Rb7Nq2Wz9Ks4Lx6H"


class Model(BaseModel):
    id: ApiText
    context: dict


class TestApiText:
    def test_number_becomes_text(self):
        assert Model(id=7, context={}).id == "7"

    def test_text_is_kept(self):
        assert Model(id="7", context={}).id == "7"

    def test_other_types_are_rejected(self):
        with pytest.raises(ValidationError):
            Model(id=None, context={})
        with pytest.raises(ValidationError):
            Model(id=True, context={})


class TestInstallation:
    def test_installation_from_endpoint(self):
        installation = installation_from_endpoint(OPENNEBULA_ENDPOINT)

        assert installation.id == OPENNEBULA_ENDPOINT
        assert installation.name == "opennebula.test"

    def test_credentials_in_the_endpoint_are_not_kept(self):
        installation = installation_from_endpoint(
            f"https://auditor:{SECRET}@opennebula.test/RPC2"
        )

        assert installation.id == "https://opennebula.test/RPC2"
        assert leaked_fragments(str(installation.dict()), [SECRET]) == []

    def test_endpoint_that_is_not_a_url(self):
        installation = installation_from_endpoint(None)

        assert installation.id == "opennebula"
        assert installation.name == "opennebula"


class TestDescribeError:
    def test_validation_error_names_the_fields_only(self):
        with pytest.raises(ValidationError) as error:
            Model(id=None, context=SECRET)

        description = describe_error(error.value)

        assert description == "ValidationError in field(s): context, id"
        assert leaked_fragments(description, [SECRET]) == []

    def test_other_errors_give_the_type_only(self):
        description = describe_error(ValueError(f"cannot parse {SECRET}"))

        assert description == "ValueError"


class TestServiceErrorLog:
    # A CONTEXT that is not a dict fails the validation of the model, and the
    # text of the pydantic error quotes the value received.
    def test_log_names_the_field_and_not_its_value(self, caplog):
        with caplog.at_level(logging.ERROR):
            template_service = make_template_service(
                [make_api_template({"CONTEXT": CONTEXT_PASSWORD})]
            )

        assert template_service.templates == []
        assert "context" in caplog.text
        assert "ValidationError" in caplog.text
        assert leaked_fragments(caplog.text, [CONTEXT_PASSWORD]) == []
