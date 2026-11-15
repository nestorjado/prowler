from prowler.lib.logger import logger
from prowler.lib.check.models import Check
from prowler.providers.opennebula.lib.service.service import unread_findings
from prowler.providers.opennebula.models import Check_Report_OpenNebula
from prowler.providers.opennebula.services.acc.acc_client import acc_client

# Built-in driver of OpenNebula: user name and password, kept by OpenNebula
PASSWORD_AUTH_DRIVER = "core"
# Drivers accepted as stronger than a password kept by OpenNebula: a key pair
# (ssh), a certificate (x509) or an external identity service (ldap, saml).
ACCEPTED_AUTH_DRIVERS = frozenset({"ssh", "x509", "ldap", "saml"})
# Drivers of the accounts of the OpenNebula services (server_cipher and
# server_x509), such as serveradmin: they are not accounts of people.
SERVICE_AUTH_DRIVER_PREFIX = "server_"
# OpenNebula does not show through its API whether the connection to the
# LDAP server is encrypted.
LDAP_AUTH_DRIVER = "ldap"
LDAP_NOTICE = (
    " Review that the connection of the 'ldap' driver to the LDAP server uses "
    "TLS: it cannot be read from the API."
)


def describe_users(users_by_driver: dict) -> str:
    """Drivers and their users as text, always in the same order."""
    return "; ".join(
        f"'{driver}' ({', '.join(sorted(users_by_driver[driver]))})"
        for driver in sorted(users_by_driver)
    )


class acc_auth_methods(Check):
    def execute(self):
        # What the service could not read is reported, not hidden
        findings = unread_findings(self.metadata(), acc_client)
        logger.info("Evaluating OpenNebula user authentication methods")
        core_users = []
        accepted = {}
        unknown = {}
        for user in acc_client.users:
            driver = user.auth_driver
            # Ignore the accounts of the OpenNebula services
            if driver.startswith(SERVICE_AUTH_DRIVER_PREFIX):
                continue
            if driver == PASSWORD_AUTH_DRIVER:
                core_users.append(user.name)
            elif driver in ACCEPTED_AUTH_DRIVERS:
                accepted.setdefault(driver, []).append(user.name)
            else:
                unknown.setdefault(driver, []).append(user.name)

        # Nothing to evaluate: no users, or only accounts of the services
        if not core_users and not accepted and not unknown:
            return findings

        # The check evaluates the installation as a whole, not one user
        report = Check_Report_OpenNebula(
            metadata=self.metadata(),
            resource=acc_client.installation,
        )
        ldap_notice = LDAP_NOTICE if LDAP_AUTH_DRIVER in accepted else ""

        if core_users and not accepted and not unknown:
            report.status = "FAIL"
            report.status_extended = (
                "All OpenNebula users use only the 'core' authentication driver (username and password). It is recommended to integrate stronger authentication methods such as LDAP, SSH, or x509."
            )
        elif not core_users and not unknown:
            report.status = "PASS"
            report.status_extended = (
                "All users use an accepted authentication driver: "
                f"{describe_users(accepted)}.{ldap_notice}"
            )
        else:
            report.status = "MANUAL"
            details = []
            if core_users:
                details.append(
                    f"{len(core_users)} user(s) use the 'core' driver, username "
                    f"and password ({', '.join(sorted(core_users))})"
                )
            if unknown:
                details.append(
                    "the strength of these drivers is not known and must be "
                    f"reviewed: {describe_users(unknown)}"
                )
            if accepted:
                details.append(
                    f"the rest use an accepted driver: {describe_users(accepted)}"
                )
            message = "; ".join(details)
            report.status_extended = (
                f"{message[0].upper()}{message[1:]}.{ldap_notice}"
            )
        findings.append(report)
        return findings
