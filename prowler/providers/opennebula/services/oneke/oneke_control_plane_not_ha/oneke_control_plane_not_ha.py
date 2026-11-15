from prowler.lib.check.models import Check
from prowler.lib.logger import logger
from prowler.providers.opennebula.lib.service.service import (
    config_number,
    unread_findings,
)
from prowler.providers.opennebula.models import Check_Report_OpenNebula
from prowler.providers.opennebula.services.oneke.oneke_client import oneke_client
from prowler.providers.opennebula.services.oneke.oneke_service import (
    ROLE_MASTER,
    ROLE_VNF,
)

# Nodes that the OneKE documentation asks for to have high availability: the
# control plane (master) and the load balancer in front of it (vnf). Each one
# can be changed in the "opennebula" section of the configuration file
# (oneke_min_master_nodes and oneke_min_vnf_nodes).
DEFAULT_MIN_MASTER_NODES = 3
DEFAULT_MIN_VNF_NODES = 2


class oneke_control_plane_not_ha(Check):
    def execute(self):
        # What the service could not read is reported, not hidden
        findings = unread_findings(self.metadata(), oneke_client)
        logger.info("Checking the high availability of the OneKE control planes...")
        minimums = {
            ROLE_MASTER: config_number(
                oneke_client.audit_config,
                "oneke_min_master_nodes",
                DEFAULT_MIN_MASTER_NODES,
                minimum=1,
                integer=True,
            ),
            ROLE_VNF: config_number(
                oneke_client.audit_config,
                "oneke_min_vnf_nodes",
                DEFAULT_MIN_VNF_NODES,
                minimum=1,
                integer=True,
            ),
        }
        for service in oneke_client.services:
            report = Check_Report_OpenNebula(
                metadata=self.metadata(),
                resource=service,
            )
            sizes = []
            below_minimum = []
            missing_roles = []
            for role_name, minimum in minimums.items():
                role = service.role(role_name)
                if role is None:
                    missing_roles.append(role_name)
                    continue
                # The cardinality is the number of nodes that OneFlow keeps
                # deployed for the role
                nodes = (
                    role.cardinality
                    if role.cardinality is not None
                    else len(role.nodes)
                )
                sizes.append(f"{nodes} {role_name} node(s)")
                if nodes < minimum:
                    below_minimum.append(
                        f"{nodes} {role_name} node(s) (at least {minimum} needed)"
                    )

            if below_minimum:
                report.status = "FAIL"
                report.status_extended = (
                    f"OneKE service {service.name} (ID {service.id}) is not highly "
                    f"available: {', '.join(below_minimum)}."
                )
            elif missing_roles:
                report.status = "MANUAL"
                report.status_extended = (
                    f"OneKE service {service.name} (ID {service.id}) has no "
                    f"{' nor '.join(missing_roles)} role: its high availability "
                    "cannot be evaluated."
                )
            else:
                report.status = "PASS"
                report.status_extended = (
                    f"OneKE service {service.name} (ID {service.id}) has "
                    f"{' and '.join(sizes)}."
                )
            findings.append(report)
        return findings
