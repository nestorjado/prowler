from prowler.lib.check.models import Check
from prowler.lib.logger import logger
from prowler.providers.opennebula.lib.service.service import unread_findings
from prowler.providers.opennebula.models import Check_Report_OpenNebula
from prowler.providers.opennebula.services.oneke.oneke_client import oneke_client

# State of a OneFlow service with all its roles deployed
RUNNING_STATE = 2
# States of an operation in progress (deploying, scaling, undeploying, on
# hold): the service leaves them by itself, so they are not a failure yet.
TRANSITIONAL_STATES = frozenset({0, 1, 3, 8, 10, 11, 12, 15})
# Every other known state reports an error (WARNING, FAILED_*) or that the
# service has ended (DONE).
KNOWN_STATES = frozenset(range(16))


class oneke_service_not_running(Check):
    def execute(self):
        # What the service could not read is reported, not hidden
        findings = unread_findings(self.metadata(), oneke_client)
        logger.info("Checking the state of the OneKE services...")
        for service in oneke_client.services:
            report = Check_Report_OpenNebula(
                metadata=self.metadata(),
                resource=service,
            )
            if service.state == RUNNING_STATE:
                report.status = "PASS"
                report.status_extended = (
                    f"OneKE service {service.name} (ID {service.id}) is in state "
                    f"{service.state_name}."
                )
            elif service.state not in KNOWN_STATES:
                report.status = "MANUAL"
                report.status_extended = (
                    f"The state of OneKE service {service.name} (ID {service.id}) "
                    "could not be read or is not a known state of OneFlow."
                )
            elif service.state in TRANSITIONAL_STATES:
                report.status = "MANUAL"
                report.status_extended = (
                    f"OneKE service {service.name} (ID {service.id}) is in the "
                    f"transitional state {service.state_name}: an operation is in "
                    "progress. Run the check again when it ends."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"OneKE service {service.name} (ID {service.id}) is not running: "
                    f"its state is {service.state_name}."
                )
            findings.append(report)
        return findings
