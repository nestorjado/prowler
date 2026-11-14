from unittest.mock import MagicMock

OPENNEBULA_ENDPOINT = "http://opennebula.test:2633/RPC2"
OPENNEBULA_USERNAME = "auditor"


def set_mocked_opennebula_provider() -> MagicMock:
    provider = MagicMock()

    provider.type = "opennebula"
    provider.session.endpoint = OPENNEBULA_ENDPOINT
    provider.session.username = OPENNEBULA_USERNAME

    return provider
