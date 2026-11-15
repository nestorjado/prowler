from prowler.lib.check.models import Check
from prowler.lib.logger import logger
from prowler.providers.opennebula.lib.service.service import unread_findings
from prowler.providers.opennebula.models import Check_Report_OpenNebula
from prowler.providers.opennebula.services.oneke.oneke_client import oneke_client
from prowler.providers.opennebula.services.oneke.oneke_service import ROLE_VNF

# The vnf nodes are the entry point of a OneKE cluster: they are the only
# ones that OneKE connects to the public network, so they are not evaluated.
EXPOSED_BY_DESIGN_ROLES = frozenset({ROLE_VNF})


class oneke_node_public_nic(Check):
    def execute(self):
        # What the service could not read is reported, not hidden
        findings = unread_findings(self.metadata(), oneke_client)
        logger.info("Checking for OneKE nodes with public addresses...")
        for service in oneke_client.services:
            for role in service.roles:
                if role.name.lower() in EXPOSED_BY_DESIGN_ROLES:
                    continue
                for node in role.nodes:
                    report = Check_Report_OpenNebula(
                        metadata=self.metadata(),
                        resource=node,
                    )
                    node_description = (
                        f"Node {node.name} (VM {node.id}, role {role.name}) of OneKE "
                        f"service {service.name} (ID {service.id})"
                    )
                    public_addresses = [
                        address for nic in node.nics for address in nic.public_addresses
                    ]
                    if not node.nics_read:
                        report.status = "MANUAL"
                        report.status_extended = (
                            f"{node_description} could not be read: its network "
                            "interfaces are unknown."
                        )
                    elif public_addresses:
                        report.status = "FAIL"
                        report.status_extended = (
                            f"{node_description} has a network interface with a "
                            f"public address: {', '.join(public_addresses)}."
                        )
                    else:
                        report.status = "PASS"
                        report.status_extended = (
                            f"{node_description} has no network interface with a "
                            "public address."
                        )
                    findings.append(report)
        return findings
