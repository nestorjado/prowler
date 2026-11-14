import importlib
import json
from unittest import mock
from unittest.mock import MagicMock

OPENNEBULA_ENDPOINT = "http://opennebula.test:2633/RPC2"
OPENNEBULA_USERNAME = "auditor"


def set_mocked_opennebula_provider() -> MagicMock:
    provider = MagicMock()

    provider.type = "opennebula"
    provider.session.endpoint = OPENNEBULA_ENDPOINT
    provider.session.username = OPENNEBULA_USERNAME

    return provider


def run_check(module_path, class_name, client_name, client):
    """Run a check with its service client replaced by ``client``."""
    with (
        mock.patch(
            "prowler.providers.common.provider.Provider.get_global_provider",
            return_value=set_mocked_opennebula_provider(),
        ),
        mock.patch(f"{module_path}.{client_name}", new=client),
    ):
        check_module = importlib.import_module(module_path)
        check = getattr(check_module, class_name)()
        return check.execute()


def import_service_module(module_path):
    """Import a service module without needing a real provider."""
    with mock.patch(
        "prowler.providers.common.provider.Provider.get_global_provider",
        return_value=set_mocked_opennebula_provider(),
    ):
        return importlib.import_module(module_path)


def parse_api_xml(xml):
    """Parse an XML document as pyone does with the answers of the API.

    The services receive these objects, so the tests built on them use the
    same types as the real binding (numbers for IDs and states, ordered
    dicts for templates...).
    """
    from pyone import bindings

    return bindings.parseString(xml.encode(), silence=True)


def serialize_report(report):
    """The whole finding as text: status, messages, metadata and resource."""
    return json.dumps(vars(report), default=vars)


def secret_fragments(secret, min_length=3):
    """Every substring of the secret with at least ``min_length`` characters."""
    return {
        secret[start:end]
        for start in range(len(secret))
        for end in range(start + min_length, len(secret) + 1)
    }


def leaked_fragments(text, secrets, min_length=3):
    """Fragments of any of the secrets that appear in ``text``."""
    return sorted(
        fragment
        for secret in secrets
        for fragment in secret_fragments(secret, min_length)
        if fragment in text
    )
