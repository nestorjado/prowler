from tests.providers.opennebula.opennebula_fixtures import run_check
from tests.providers.opennebula.services.host.conftest import (
    HOST_NAME,
    make_host,
    make_host_client,
)

MODULE = (
    "prowler.providers.opennebula.services.host.host_is_overloaded.host_is_overloaded"
)
CLASS = "host_is_overloaded"
CLIENT = "host_client"


def run_with_hosts(hosts, audit_config=None):
    return run_check(MODULE, CLASS, CLIENT, make_host_client(hosts, audit_config))


class TestHostIsOverloaded:
    def test_no_hosts(self):
        result = run_with_hosts([])

        assert len(result) == 0

    def test_usage_within_limits_pass(self):
        result = run_with_hosts(
            [make_host(total_cpu=800, used_cpu=100, total_mem=8000, used_mem=1000)]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"
        assert HOST_NAME in result[0].status_extended
        assert result[0].resource_name == HOST_NAME

    def test_usage_at_the_threshold_pass(self):
        # The threshold (90 %) is exclusive
        result = run_with_hosts(
            [make_host(total_cpu=1000, used_cpu=900, total_mem=1000, used_mem=900)]
        )

        assert result[0].status == "PASS"

    def test_cpu_overloaded_fail(self):
        result = run_with_hosts(
            [make_host(total_cpu=800, used_cpu=760, total_mem=8000, used_mem=1000)]
        )

        assert len(result) == 1
        assert result[0].status == "FAIL"
        assert HOST_NAME in result[0].status_extended
        assert "CPU usage is 95.0%" in result[0].status_extended
        assert "Memory" not in result[0].status_extended

    def test_memory_overloaded_fail(self):
        result = run_with_hosts(
            [make_host(total_cpu=800, used_cpu=100, total_mem=8000, used_mem=7600)]
        )

        assert result[0].status == "FAIL"
        assert "Memory usage is 95.0%" in result[0].status_extended
        assert "CPU" not in result[0].status_extended

    def test_cpu_and_memory_overloaded_fail(self):
        result = run_with_hosts(
            [make_host(total_cpu=800, used_cpu=800, total_mem=8000, used_mem=8000)]
        )

        assert result[0].status == "FAIL"
        assert "CPU usage is 100.0%" in result[0].status_extended
        assert "Memory usage is 100.0%" in result[0].status_extended

    def test_host_without_capacity_data_pass(self):
        result = run_with_hosts(
            [make_host(total_cpu=None, used_cpu=None, total_mem=None, used_mem=None)]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    def test_host_with_zero_capacity_pass(self):
        result = run_with_hosts(
            [make_host(total_cpu=0, used_cpu=0, total_mem=0, used_mem=0)]
        )

        assert len(result) == 1
        assert result[0].status == "PASS"

    # H015: the thresholds can be set in the configuration file
    def test_lower_cpu_threshold_from_config_fail(self):
        result = run_with_hosts(
            [make_host(total_cpu=1000, used_cpu=600, total_mem=1000, used_mem=600)],
            {"host_cpu_usage_threshold": 0.5},
        )

        assert result[0].status == "FAIL"
        assert "CPU usage is 60.0%" in result[0].status_extended
        # The memory threshold keeps its default
        assert "Memory" not in result[0].status_extended

    def test_lower_memory_threshold_from_config_fail(self):
        result = run_with_hosts(
            [make_host(total_cpu=1000, used_cpu=600, total_mem=1000, used_mem=600)],
            {"host_memory_usage_threshold": 0.5},
        )

        assert result[0].status == "FAIL"
        assert "Memory usage is 60.0%" in result[0].status_extended
        assert "CPU" not in result[0].status_extended

    def test_higher_thresholds_from_config_pass(self):
        result = run_with_hosts(
            [make_host(total_cpu=1000, used_cpu=950, total_mem=1000, used_mem=950)],
            {"host_cpu_usage_threshold": 0.99, "host_memory_usage_threshold": 0.99},
        )

        assert result[0].status == "PASS"

    def test_invalid_thresholds_in_config_use_the_defaults(self):
        for invalid in ("high", 90, -0.1, True, None):
            result = run_with_hosts(
                [make_host(total_cpu=1000, used_cpu=950, total_mem=1000, used_mem=100)],
                {"host_cpu_usage_threshold": invalid},
            )

            assert result[0].status == "FAIL", invalid

            result = run_with_hosts(
                [make_host(total_cpu=1000, used_cpu=850, total_mem=1000, used_mem=100)],
                {"host_cpu_usage_threshold": invalid},
            )

            assert result[0].status == "PASS", invalid
