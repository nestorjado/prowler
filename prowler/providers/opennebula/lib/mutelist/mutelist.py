from prowler.lib.mutelist.mutelist import Mutelist
from prowler.lib.outputs.utils import unroll_dict, unroll_tags
from prowler.providers.opennebula.models import Check_Report_OpenNebula


class OpennebulaMutelist(Mutelist):
    """Mutelist of the OpenNebula provider.

    The account of the mutelist file is the name of the OpenNebula user of
    the scan. The mutelist keeps it because the core of Prowler calls
    is_finding_muted with the finding only: get_mutelist_finding_args is for
    providers installed outside the prowler package.
    """

    def __init__(
        self,
        account_name: str,
        mutelist_path: str = "",
        mutelist_content: dict = {},
    ):
        super().__init__(mutelist_path, mutelist_content)
        self._account_name = account_name

    def is_finding_muted(self, finding: Check_Report_OpenNebula) -> bool:
        return self.is_muted(
            self._account_name,
            finding.check_metadata.CheckID,
            # OpenNebula has no regions: same text as in the reports
            finding.location or "global",
            finding.resource_name,
            unroll_dict(unroll_tags(finding.resource_tags)),
        )
