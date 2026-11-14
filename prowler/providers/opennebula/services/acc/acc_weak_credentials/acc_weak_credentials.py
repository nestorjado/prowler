from prowler.lib.logger import logger
from prowler.lib.check.models import Check
from prowler.providers.opennebula.models import Check_Report_OpenNebula
from prowler.providers.opennebula.services.acc.acc_client import acc_client

# Only this driver keeps a password hash in OpenNebula. With any other driver
# the password field holds something else (or nothing), so comparing it with
# the list of common passwords would be meaningless.
PASSWORD_AUTH_DRIVER = "core"


class acc_weak_credentials(Check):
    def execute(self):
        findings = []
        logger.info("Checking for common passwords in OpenNebula users...")
        for user in acc_client.users:
            report = Check_Report_OpenNebula(
                metadata=self.metadata(),
                resource=user,
            )
            if user.auth_driver != PASSWORD_AUTH_DRIVER:
                report.status = "MANUAL"
                report.status_extended = (
                    f"User {user.name} authenticates with the '{user.auth_driver}' driver: "
                    "its password is not stored in OpenNebula and cannot be evaluated."
                )
            elif acc_client.is_password_in_common_list(user):
                report.status = "FAIL"
                report.status_extended = (
                    f"User {user.name} has a password found in the list of common passwords."
                )
            else:
                # The check only knows the hash: it cannot tell if the password is strong.
                report.status = "PASS"
                report.status_extended = (
                    f"User {user.name} password was not found in the list of common passwords. "
                    "This does not prove that the password is strong."
                )
            findings.append(report)
        return findings
