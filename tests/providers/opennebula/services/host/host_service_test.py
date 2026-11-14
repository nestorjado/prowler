from tests.providers.opennebula.opennebula_fixtures import parse_api_xml
from tests.providers.opennebula.services.host.conftest import (
    HOST_NAME,
    HOST_STATE_DISABLED,
    HOST_STATE_ERROR,
    host_xml,
    make_host,
    make_host_service,
)


def make_host_service_from_xml(*hosts_xml):
    host_pool = parse_api_xml(f"<HOST_POOL>{''.join(hosts_xml)}</HOST_POOL>")
    return make_host_service(host_pool.HOST)


class TestHostService:
    def test_no_hosts(self):
        host_service = make_host_service([])

        assert host_service.hosts == []

    # H017: pyone returns the ID and the state as numbers.
    def test_get_hosts_from_api_xml(self):
        host_service = make_host_service_from_xml(host_xml())

        assert len(host_service.hosts) == 1
        host = host_service.hosts[0]
        assert host.id == "0"
        assert host.name == HOST_NAME
        assert host.state == "2"
        assert host.im_mad == "kvm"
        assert host.vm_mad == "kvm"
        assert host.total_cpu == 800
        assert host.used_cpu == 100
        assert host.total_mem == 8000000
        assert host.used_mem == 1048576
        assert host.running_vms == 1
        assert host.online is True

    def test_host_version_from_template(self):
        host_service = make_host_service_from_xml(host_xml(version="7.2.0"))

        assert host_service.hosts[0].version == "7.2.0"

    def test_host_without_version(self):
        host_service = make_host_service_from_xml(host_xml(version=None))

        assert len(host_service.hosts) == 1
        assert host_service.hosts[0].version is None

    def test_host_states(self):
        host_service = make_host_service_from_xml(
            host_xml(host_id=0, name="node1"),
            host_xml(host_id=1, name="node2", state=HOST_STATE_ERROR),
            host_xml(host_id=2, name="node3", state=HOST_STATE_DISABLED),
        )

        assert [host.name for host in host_service.hosts] == [
            "node1",
            "node2",
            "node3",
        ]
        assert [host.online for host in host_service.hosts] == [True, False, False]
        assert [host.state for host in host_service.hosts] == ["2", "3", "4"]

    def test_host_id_and_state_as_number_or_text(self):
        assert make_host(host_id=0, state=2).id == "0"
        assert make_host(host_id=0, state=2).state == "2"
        assert make_host(host_id="0", state="2").id == "0"

    # H009: a host carries no secrets, so the whole model goes to the report.
    def test_host_dict(self):
        assert sorted(make_host().dict()) == [
            "healthy",
            "id",
            "im_mad",
            "name",
            "online",
            "running_vms",
            "state",
            "total_cpu",
            "total_mem",
            "used_cpu",
            "used_mem",
            "version",
            "vm_mad",
        ]
