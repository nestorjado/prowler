"""Configuration of the tests of the OpenNebula provider.

The end to end tests (marker ``e2e``) launch Prowler in another process
against a fake OpenNebula and take around a minute, so they are left out of
a normal run. To run them:

    pytest tests/providers/opennebula -m e2e                 # only them
    pytest tests/providers/opennebula -m "e2e or not e2e"    # everything
"""

E2E_MARKER = "e2e"


def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        f"{E2E_MARKER}: end to end test that launches Prowler against a fake "
        "OpenNebula (slow; run it with -m e2e)",
    )


def pytest_collection_modifyitems(config, items):
    """Leave the end to end tests out unless the marker is asked for."""
    if E2E_MARKER in (config.getoption("markexpr", "") or ""):
        return
    selected = []
    deselected = []
    for item in items:
        if item.get_closest_marker(E2E_MARKER):
            deselected.append(item)
        else:
            selected.append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
        items[:] = selected
