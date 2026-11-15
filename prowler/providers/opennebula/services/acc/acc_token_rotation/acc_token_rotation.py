from prowler.lib.logger import logger
from prowler.lib.check.models import Check
from prowler.providers.opennebula.lib.service.service import unread_findings
from prowler.providers.opennebula.models import Check_Report_OpenNebula
from prowler.providers.opennebula.services.acc.acc_client import acc_client

class acc_token_rotation(Check):
    def execute(self):
        # What the service could not read is reported, not hidden
        findings = unread_findings(self.metadata(), acc_client)
        logger.info("Checking for non-expiring API tokens in users...")
        for user in acc_client.users:
            report = Check_Report_OpenNebula(
                metadata=self.metadata(),
                resource=user,
            )
            tokens = getattr(user, "tokens", None) or []
            # Evaluate every token before deciding, so the result does not
            # depend on the order in which the API returns them.
            non_expiring_tokens = [
                token for token in tokens if token.get("expiration") == -1
            ]
            unknown_expiration_tokens = [
                token for token in tokens if token.get("expiration") is None
            ]
            # The messages never include any part of a token value.
            if not getattr(user, "tokens_read", True):
                # H022: unknown is not the same as none
                report.status = "MANUAL"
                report.status_extended = (
                    f"The API tokens of user {user.name} could not be read: "
                    "the check could not be evaluated for this user."
                )
            elif non_expiring_tokens:
                report.status = "FAIL"
                report.status_extended = (
                    f"User {user.name} has {len(non_expiring_tokens)} non-expiring "
                    f"API token(s) out of {len(tokens)}."
                )
            elif unknown_expiration_tokens:
                report.status = "MANUAL"
                report.status_extended = (
                    f"User {user.name} has {len(unknown_expiration_tokens)} API token(s) "
                    f"out of {len(tokens)} whose expiration could not be read."
                )
            elif tokens:
                report.status = "PASS"
                report.status_extended = (
                    f"User {user.name} has {len(tokens)} API token(s), all with expiration."
                )
            else:
                report.status = "PASS"
                report.status_extended = f"User {user.name} has no API tokens."
            findings.append(report)
        return findings
