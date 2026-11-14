from tests.providers.opennebula.opennebula_fixtures import (
    leaked_fragments,
    run_check,
    serialize_report,
)
from tests.providers.opennebula.services.vm.conftest import (
    CONTEXT_SECRET,
    CONTEXT_WITH_SECRET,
    VM_NAME,
    make_vm,
    make_vm_client,
)

MODULE = (
    "prowler.providers.opennebula.services.vm.vm_context_insecure.vm_context_insecure"
)
CLASS = "vm_context_insecure"
CLIENT = "vm_client"


class TestVmContextInsecure:
    # H009: no secret of the CONTEXT may reach the serialized report.
    def test_report_does_not_leak_context_secrets(self):
        vm = make_vm(context=CONTEXT_WITH_SECRET)

        result = run_check(MODULE, CLASS, CLIENT, make_vm_client([vm]))

        assert len(result) == 1
        serialized_report = serialize_report(result[0])
        assert VM_NAME in serialized_report
        assert leaked_fragments(serialized_report, [CONTEXT_SECRET]) == []
        assert sorted(result[0].resource) == ["gname", "id", "name", "state", "uname"]
