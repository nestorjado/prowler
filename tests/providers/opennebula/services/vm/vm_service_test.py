from types import SimpleNamespace

from tests.providers.opennebula.opennebula_fixtures import (
    leaked_fragments,
    parse_api_xml,
)
from tests.providers.opennebula.services.vm.conftest import (
    CONTEXT_SECRET,
    CONTEXT_WITH_SECRET,
    VM_NAME,
    make_api_vm,
    make_vm,
    make_vm_service,
    vm_xml,
)


def make_vm_service_from_xml(*vms_xml):
    # The pool lists the VMs and the service asks for each one by its ID
    return make_vm_service([parse_api_xml(xml) for xml in vms_xml])


class TestVMService:
    def test_get_vms_template_as_dict(self):
        vm_service = make_vm_service(
            [make_api_vm({"CONTEXT": CONTEXT_WITH_SECRET, "CPU": "1"})]
        )

        assert len(vm_service.vms) == 1
        vm = vm_service.vms[0]
        assert vm.id == "42"
        assert vm.name == VM_NAME
        assert vm.uname == "alice"
        assert vm.gname == "users"
        assert vm.state == "3"
        assert vm.context == CONTEXT_WITH_SECRET

    def test_get_vms_template_with_attributes(self):
        # Shape of the pyone bindings: the parsed template hangs from _attributes
        template = SimpleNamespace(
            _attributes={"CONTEXT": CONTEXT_WITH_SECRET, "CPU": "1"}
        )

        vm_service = make_vm_service([make_api_vm(template)])

        assert len(vm_service.vms) == 1
        assert vm_service.vms[0].context == CONTEXT_WITH_SECRET

    def test_get_vms_without_context(self):
        vm_service = make_vm_service([make_api_vm({"CPU": "1"})])

        assert len(vm_service.vms) == 1
        assert vm_service.vms[0].context == {}

    # H009: the CONTEXT stays available to the checks...
    def test_vm_keeps_context_for_the_checks(self):
        vm = make_vm(context=CONTEXT_WITH_SECRET)

        assert vm.context["DB_PASSWORD"] == CONTEXT_SECRET
        assert vm.template_raw["CONTEXT"]["DB_PASSWORD"] == CONTEXT_SECRET

    # ...but is left out of everything that can end up in a report or a log.
    def test_vm_dict_excludes_secrets(self):
        vm = make_vm(context=CONTEXT_WITH_SECRET)

        assert sorted(vm.dict()) == ["gname", "id", "name", "state", "uname"]
        assert sorted(vm.model_dump()) == sorted(vm.dict())

    def test_vm_text_representations_exclude_secrets(self):
        vm = make_vm(context=CONTEXT_WITH_SECRET)

        for text in (repr(vm), str(vm), vm.model_dump_json()):
            assert VM_NAME in text
            assert leaked_fragments(text, [CONTEXT_SECRET]) == []

    # H017: pyone returns the ID and the state as numbers, and the template
    # as a dict.
    def test_get_vms_from_api_xml(self):
        vm_service = make_vm_service_from_xml(vm_xml(context=CONTEXT_WITH_SECRET))

        assert len(vm_service.vms) == 1
        vm = vm_service.vms[0]
        assert vm.id == "42"
        assert vm.name == VM_NAME
        assert vm.uname == "alice"
        assert vm.gname == "users"
        assert vm.state == "3"
        assert vm.context == CONTEXT_WITH_SECRET

    def test_vm_without_context_from_api_xml(self):
        vm_service = make_vm_service_from_xml(vm_xml())

        assert len(vm_service.vms) == 1
        assert vm_service.vms[0].context == {}

    # An empty CONTEXT is parsed as None: it must not make the service lose
    # this VM and the ones that follow it.
    def test_vm_with_empty_context_from_api_xml(self):
        vm_service = make_vm_service_from_xml(
            vm_xml(context={}, vm_id=42, name="a"),
            vm_xml(context=CONTEXT_WITH_SECRET, vm_id=43, name="b"),
        )

        assert [vm.name for vm in vm_service.vms] == ["a", "b"]
        assert vm_service.vms[0].context == {}

    def test_vm_id_and_state_as_number_or_text(self):
        assert make_vm(vm_id=42, state=3).id == "42"
        assert make_vm(vm_id=42, state=3).state == "3"
        assert make_vm(vm_id="42", state="3").id == "42"
