from prowler.lib.check.models import Check
from prowler.lib.logger import logger
from prowler.providers.opennebula.lib.service.service import unread_findings
from prowler.providers.opennebula.models import Check_Report_OpenNebula
from prowler.providers.opennebula.services.oneke.oneke_client import oneke_client

# Permission bits of OpenNebula and the right that each one gives
RIGHTS = {"u": "use", "m": "manage", "a": "admin"}
# Rights that nobody but the owner should have over a cluster. The members
# of the group may see the service (use), but not change or delete it.
RIGHTS_NOT_FOR_OTHERS = ("u", "m", "a")
RIGHTS_NOT_FOR_THE_GROUP = ("m", "a")


def granted_rights(permissions, who: str, bits) -> str:
    """Rights, among ``bits``, that the permissions give to ``who``, as text."""
    rights = [RIGHTS[bit] for bit in bits if getattr(permissions, f"{who}_{bit}")]
    if len(rights) > 1:
        return f"{', '.join(rights[:-1])} and {rights[-1]}"
    return "".join(rights)


class oneke_service_permissions(Check):
    def execute(self):
        # What the service could not read is reported, not hidden
        findings = unread_findings(self.metadata(), oneke_client)
        logger.info("Checking the permissions of the OneKE services...")
        for service in oneke_client.services:
            report = Check_Report_OpenNebula(
                metadata=self.metadata(),
                resource=service,
            )
            permissions = service.permissions
            excessive = []
            other_rights = granted_rights(permissions, "other", RIGHTS_NOT_FOR_OTHERS)
            if other_rights:
                excessive.append(
                    f"any user of OpenNebula has the rights to {other_rights} it"
                )
            group_rights = granted_rights(permissions, "group", RIGHTS_NOT_FOR_THE_GROUP)
            if group_rights:
                excessive.append(
                    f"the members of the group {service.gname} have the rights to "
                    f"{group_rights} it"
                )

            if excessive:
                report.status = "FAIL"
                report.status_extended = (
                    f"OneKE service {service.name} (ID {service.id}), owned by "
                    f"{service.uname}, has the permissions {permissions.as_text()}: "
                    f"{'; '.join(excessive)}."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"OneKE service {service.name} (ID {service.id}), owned by "
                    f"{service.uname}, has the permissions {permissions.as_text()}: "
                    "only its owner can change it."
                )
            findings.append(report)
        return findings
