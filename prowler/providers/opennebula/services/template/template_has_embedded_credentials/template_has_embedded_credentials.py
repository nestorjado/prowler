from prowler.lib.logger import logger
from prowler.lib.check.models import Check
from prowler.providers.opennebula.lib.context.context import embedded_secret_keys
from prowler.providers.opennebula.lib.service.service import unread_findings
from prowler.providers.opennebula.models import Check_Report_OpenNebula
from prowler.providers.opennebula.services.template.template_client import template_client

class template_has_embedded_credentials(Check):
    def execute(self):
        # What the service could not read is reported, not hidden
        findings = unread_findings(self.metadata(), template_client)
        logger.info("Checking for OpenNebula templates with embedded credentials or secrets in CONTEXT...")

        for template in template_client.templates:
            report = Check_Report_OpenNebula(
                metadata=self.metadata(),
                resource=template,
            )
            # Names of the keys only: the values never reach the message
            embedded_secrets = embedded_secret_keys(template.context)

            if embedded_secrets:
                report.status = "FAIL"
                report.status_extended = (
                    f"Template {template.name} has embedded sensitive fields in CONTEXT: {', '.join(embedded_secrets)}."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"Template {template.name} has no embedded credentials in CONTEXT."
                )

            findings.append(report)

        return findings
