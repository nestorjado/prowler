"""The end to end tests are slow: they only run when they are asked for."""

from types import SimpleNamespace
from unittest import mock

from tests.providers.opennebula import conftest as opennebula_conftest
from tests.providers.opennebula import opennebula_e2e_test


def make_item(name, e2e):
    item = mock.MagicMock()
    item.name = name
    item.get_closest_marker.side_effect = lambda marker: (
        object() if e2e and marker == "e2e" else None
    )
    return item


def make_config(marker_expression):
    config = mock.MagicMock()
    config.getoption.return_value = marker_expression
    return config


def collect(marker_expression):
    items = [make_item("unit", False), make_item("end_to_end", True)]
    config = make_config(marker_expression)
    opennebula_conftest.pytest_collection_modifyitems(config, items)
    return [item.name for item in items], config


class TestEndToEndMarker:
    def test_the_end_to_end_tests_carry_the_marker(self):
        marks = getattr(opennebula_e2e_test, "pytestmark", [])
        marks = marks if isinstance(marks, list) else [marks]

        assert "e2e" in [mark.name for mark in marks]

    def test_they_are_left_out_of_a_normal_run(self):
        names, config = collect("")

        assert names == ["unit"]
        deselected = config.hook.pytest_deselected.call_args.kwargs["items"]
        assert [item.name for item in deselected] == ["end_to_end"]

    def test_they_run_when_the_marker_is_asked_for(self):
        for expression in ("e2e", "e2e or not e2e"):
            names, config = collect(expression)

            assert names == ["unit", "end_to_end"], expression
            assert config.hook.pytest_deselected.call_count == 0

    def test_another_marker_expression_does_not_bring_them_back(self):
        names, _ = collect("not slow")

        assert names == ["unit"]

    def test_the_marker_is_registered(self):
        config = SimpleNamespace(addinivalue_line=mock.MagicMock())

        opennebula_conftest.pytest_configure(config)

        section, line = config.addinivalue_line.call_args.args
        assert section == "markers"
        assert line.startswith("e2e:")
