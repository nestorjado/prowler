from prowler.lib.logger import logger
from prowler.lib.check.models import Check
from prowler.providers.opennebula.lib.context.context import embedded_secret_keys
from prowler.providers.opennebula.lib.service.service import unread_findings
from prowler.providers.opennebula.models import Check_Report_OpenNebula
from prowler.providers.opennebula.services.vm.vm_client import vm_client

class vm_context_insecure(Check):
    def execute(self):
        # What the service could not read is reported, not hidden
        findings = unread_findings(self.metadata(), vm_client)
        logger.info("Checking for OpenNebula VMs with insecure secrets in CONTEXT...")

        for vm in vm_client.vms:
            report = Check_Report_OpenNebula(
                metadata=self.metadata(),
                resource=vm,
            )
            # Names of the keys only: the values never reach the message
            insecure_secrets = embedded_secret_keys(vm.context)

            if insecure_secrets:
                report.status = "FAIL"
                # The keys are found by the words of their names: each one
                # is a possible secret, to be reviewed by a person
                report.status_extended = (
                    f"VM {vm.name} has a possible secret written in CONTEXT, in the "
                    f"key(s): {', '.join(insecure_secrets)}. The values are not shown."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"VM {vm.name} has no insecure secrets detected in CONTEXT."
                )

            findings.append(report)

        return findings
