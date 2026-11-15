import logging

import pytest
from pydantic import BaseModel, ValidationError

from prowler.providers.opennebula.lib.service.service import (
    ApiText,
    config_number,
    describe_error,
    installation_from_endpoint,
    is_public_address,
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


class TestIsPublicAddress:
    def test_globally_routable_addresses(self):
        for address in ("93.184.216.34", "8.8.8.8", "2a00:1450:4003:80f::200e"):
            assert is_public_address(address), address

    def test_addresses_that_are_not_globally_routable(self):
        for address in (
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "127.0.0.1",
            "169.254.1.1",
            "100.64.0.1",
            "192.0.2.1",
            "fd00::11",
            "fe80::1",
            "::1",
        ):
            assert not is_public_address(address), address

    def test_text_that_is_not_an_address(self):
        for address in ("", "not-an-address", None, "10.0.0.1/24"):
            assert not is_public_address(address), address


class TestConfigNumber:
    def test_value_of_the_configuration(self):
        assert config_number({"threshold": 0.5}, "threshold", 0.9, 0, 1) == 0.5
        assert config_number({"nodes": 5}, "nodes", 3, 1) == 5

    def test_default_when_the_key_is_missing(self):
        assert config_number({}, "threshold", 0.9, 0, 1) == 0.9
        assert config_number(None, "threshold", 0.9, 0, 1) == 0.9

    def test_default_when_the_value_is_not_a_number(self):
        for invalid in ("0.5", None, True, [0.5]):
            assert config_number({"threshold": invalid}, "threshold", 0.9, 0, 1) == 0.9

    def test_default_when_the_value_is_out_of_range(self):
        assert config_number({"threshold": 1.5}, "threshold", 0.9, 0, 1) == 0.9
        assert config_number({"threshold": -1}, "threshold", 0.9, 0, 1) == 0.9
        assert config_number({"nodes": 0}, "nodes", 3, 1) == 3

    def test_whole_number_required(self):
        assert config_number({"nodes": 2.5}, "nodes", 3, 1, integer=True) == 3
        assert config_number({"nodes": 2}, "nodes", 3, 1, integer=True) == 2

    def test_invalid_value_is_logged_without_failing(self, caplog):
        with caplog.at_level(logging.WARNING):
            config_number({"threshold": "high"}, "threshold", 0.9, 0, 1)

        assert "threshold" in caplog.text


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
