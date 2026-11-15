from prowler.lib.logger import logger
from prowler.lib.check.models import Check
from prowler.providers.opennebula.lib.service.service import (
    config_number,
    unread_findings,
)
from prowler.providers.opennebula.models import Check_Report_OpenNebula
from prowler.providers.opennebula.services.host.host_client import host_client

# Share of the capacity of a host above which it is reported as overloaded.
# Each one can be changed in the "opennebula" section of the configuration
# file (host_cpu_usage_threshold and host_memory_usage_threshold).
DEFAULT_CPU_USAGE_THRESHOLD = 0.9
DEFAULT_MEMORY_USAGE_THRESHOLD = 0.9


class host_is_overloaded(Check):
    def execute(self):
        # What the service could not read is reported, not hidden
        findings = unread_findings(self.metadata(), host_client)
        logger.info("Checking for OpenNebula hosts with resource overuse or imbalance...")
        cpu_threshold = config_number(
            host_client.audit_config,
            "host_cpu_usage_threshold",
            DEFAULT_CPU_USAGE_THRESHOLD,
            minimum=0,
            maximum=1,
        )
        memory_threshold = config_number(
            host_client.audit_config,
            "host_memory_usage_threshold",
            DEFAULT_MEMORY_USAGE_THRESHOLD,
            minimum=0,
            maximum=1,
        )
        for host in host_client.hosts:
            report = Check_Report_OpenNebula(
                metadata=self.metadata(),
                resource=host,
            )
            overloaded = False
            details = []

            if host.total_cpu and host.used_cpu is not None:
                cpu_ratio = host.used_cpu / host.total_cpu
                if cpu_ratio > cpu_threshold:
                    overloaded = True
                    details.append(f"CPU usage is {cpu_ratio:.1%}")

            if host.total_mem and host.used_mem is not None:
                mem_ratio = host.used_mem / host.total_mem
                if mem_ratio > memory_threshold:
                    overloaded = True
                    details.append(f"Memory usage is {mem_ratio:.1%}")

            if overloaded:
                report.status = "FAIL"
                report.status_extended = f"Host {host.name} is overloaded: {', '.join(details)}."
            else:
                report.status = "PASS"
                report.status_extended = f"Host {host.name} resource usage is within safe limits."

            findings.append(report)
        return findings
