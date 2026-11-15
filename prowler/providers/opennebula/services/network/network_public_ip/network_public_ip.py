from prowler.lib.logger import logger
from prowler.lib.check.models import Check
from prowler.providers.opennebula.lib.service.service import unread_findings
from prowler.providers.opennebula.models import Check_Report_OpenNebula
from prowler.providers.opennebula.services.network.network_client import network_client

class network_public_ip(Check):
    def execute(self):
        # What the service could not read is reported, not hidden
        findings = unread_findings(self.metadata(), network_client)
        logger.info("Checking for VNets using public IP addresses...")
        for vnet in network_client.vnets:
            report = Check_Report_OpenNebula(
                metadata=self.metadata(),
                resource=vnet,
            )
            if vnet.public_ips:
                report.status = "FAIL"
                report.status_extended = (
                    f"VNet '{vnet.name}' (ID: {vnet.id}) uses public IP addresses."
                )
            elif vnet.unevaluated_ranges:
                report.status = "MANUAL"
                report.status_extended = (
                    f"VNet '{vnet.name}' (ID: {vnet.id}) has static IPv6 address "
                    f"range(s) that could not be evaluated (AR ID: "
                    f"{', '.join(vnet.unevaluated_ranges)}): their addresses were "
                    "not returned by the API. Review them manually."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"VNet '{vnet.name}' (ID: {vnet.id}) does not use public IP addresses."
                )
            findings.append(report)
        return findings
