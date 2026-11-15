import ipaddress
import logging
import time

import pytest
from pydantic import BaseModel, ValidationError

from prowler.providers.opennebula.lib.service.service import (
    ApiText,
    config_number,
    describe_error,
    installation_from_endpoint,
    is_public_address,
    network_has_public_address,
    range_has_public_address,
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


class TestRangeHasPublicAddress:
    def test_private_ranges(self):
        assert not range_has_public_address("10.0.0.1", 20)
        assert not range_has_public_address("172.16.0.1", 20)
        assert not range_has_public_address("192.168.0.1", 254)

    def test_public_range(self):
        assert range_has_public_address("93.184.216.10", 5)
        assert range_has_public_address("93.184.216.10", 1)

    def test_range_that_leaves_the_private_space(self):
        # 10.255.255.250 + 10 addresses reaches 11.0.0.3
        assert range_has_public_address("10.255.255.250", 10)
        assert not range_has_public_address("10.255.255.250", 6)
        assert range_has_public_address("10.255.255.250", 7)

    def test_ranges_that_are_not_globally_routable(self):
        for first in ("127.0.0.1", "169.254.10.1", "100.64.0.1", "192.0.2.1"):
            assert not range_has_public_address(first, 20), first

    def test_shared_address_space_and_its_neighbours(self):
        assert not range_has_public_address("100.64.0.0", 2**22)
        assert range_has_public_address("100.63.255.255", 2)
        assert range_has_public_address("100.127.255.255", 2)

    def test_ipv6_ranges(self):
        assert range_has_public_address("2a00:1450:4003::1", 100)
        assert not range_has_public_address("fd00::1", 100)
        assert not range_has_public_address("2001:db8::1", 100)
        assert not range_has_public_address("::", 2)

    def test_range_without_addresses_or_that_cannot_be_read(self):
        assert not range_has_public_address("93.184.216.10", 0)
        assert not range_has_public_address("93.184.216.10", -5)
        with pytest.raises(ValueError):
            range_has_public_address("not-an-address", 5)
        with pytest.raises(ValueError):
            range_has_public_address("10.0.0.1", "many")

    def test_range_longer_than_the_address_space(self):
        assert range_has_public_address("255.255.255.250", 100) is False
        assert range_has_public_address("0.0.0.0", 2**40)

    # H015: the cost must not depend on the size of the range
    def test_huge_ranges_take_no_time(self):
        start = time.perf_counter()

        assert not range_has_public_address("10.0.0.0", 2**24)
        assert range_has_public_address("0.0.0.0", 2**32)
        assert not range_has_public_address("fd00::", 2**100)
        assert range_has_public_address("::", 2**128)

        assert time.perf_counter() - start < 0.5

    # The answer is the same as looking at every address of the range
    def test_same_answer_as_address_by_address(self):
        boundaries = [
            "9.255.255.250",
            "10.255.255.250",
            "100.63.255.250",
            "100.127.255.250",
            "126.255.255.250",
            "127.255.255.250",
            "169.253.255.250",
            "169.254.255.250",
            "172.15.255.250",
            "172.31.255.250",
            "192.0.1.250",
            "192.0.2.250",
            "192.167.255.250",
            "192.168.255.250",
            "198.17.255.250",
            "198.19.255.250",
            "198.51.99.250",
            "203.0.112.250",
            "223.255.255.250",
            "239.255.255.250",
            "fbff:ffff:ffff:ffff:ffff:ffff:ffff:fffa",
            "fdff:ffff:ffff:ffff:ffff:ffff:ffff:fffa",
            "2001:db7:ffff:ffff:ffff:ffff:ffff:fffa",
            "2001:db8:ffff:ffff:ffff:ffff:ffff:fffa",
        ]
        for first in boundaries:
            start = ipaddress.ip_address(first)
            for size in (1, 5, 6, 7, 12):
                expected = any(
                    is_public_address(start + offset) for offset in range(size)
                )
                assert range_has_public_address(first, size) == expected, (first, size)


class TestNetworkHasPublicAddress:
    def test_networks(self):
        assert network_has_public_address("2a00:1450:4003::/64")
        assert network_has_public_address("93.184.216.0/24")
        assert not network_has_public_address("fd12:3456::/64")
        assert not network_has_public_address("2001:db8::/32")
        assert not network_has_public_address("10.0.0.0/8")
        assert network_has_public_address("10.0.0.0/7")
        assert network_has_public_address("0.0.0.0/0")

    def test_address_with_host_bits_is_taken_as_its_network(self):
        assert network_has_public_address("2a00:1450:4003::1/64")
        assert not network_has_public_address("fd00::1/64")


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
