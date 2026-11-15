from prowler.providers.common.provider import Provider
from prowler.providers.opennebula.services.oneke.oneke_service import OneKEService

oneke_client = OneKEService(Provider.get_global_provider())
