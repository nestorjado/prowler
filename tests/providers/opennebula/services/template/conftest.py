from types import SimpleNamespace
from unittest import mock

from tests.providers.opennebula.opennebula_fixtures import (
    import_service_module,
    set_mocked_opennebula_provider,
)

TEMPLATE_SERVICE_MODULE = (
    "prowler.providers.opennebula.services.template.template_service"
)

TEMPLATE_NAME = "web-server"
# Recognizable test secrets, so a fragment cannot appear by coincidence.
CONTEXT_PASSWORD = "Hk3Lp9Qz2Xv7Tn5W"
USER_INPUT_DEFAULT = "Jw8Rc4Yb6Mf1Ds0G"

CONTEXT_WITH_SECRET = {
    "NETWORK": "YES",
    "SSH_PUBLIC_KEY": "$USER[SSH_PUBLIC_KEY]",
    "PASSWORD": CONTEXT_PASSWORD,
}
CONTEXT_WITHOUT_SECRET = {
    "NETWORK": "YES",
    "SSH_PUBLIC_KEY": "$USER[SSH_PUBLIC_KEY]",
    "PASSWORD": "$USER[PASSWORD]",
}
USER_INPUTS = {"DB_PASSWORD": f"O|password|Database password||{USER_INPUT_DEFAULT}"}


def make_template(
    context=None,
    os=None,
    user_inputs=None,
    name=TEMPLATE_NAME,
    template_id="7",
):
    template_service = import_service_module(TEMPLATE_SERVICE_MODULE)
    context = context if context is not None else {}
    user_inputs = user_inputs if user_inputs is not None else {}
    os = os if os is not None else {}
    return template_service.Template(
        id=template_id,
        name=name,
        uname="alice",
        gname="users",
        context=context,
        user_inputs=user_inputs,
        os=os,
        template_raw={"CONTEXT": context, "USER_INPUTS": user_inputs, "OS": os},
    )


def make_template_client(templates):
    template_client = mock.MagicMock()
    template_client.templates = templates
    return template_client


def make_api_template(template, template_id="7", name=TEMPLATE_NAME):
    """A VM template as returned in ``templatepool.info().VMTEMPLATE``."""
    return SimpleNamespace(
        ID=template_id,
        NAME=name,
        UNAME="alice",
        GNAME="users",
        TEMPLATE=template,
    )


def make_template_service(api_templates, pool_error=None):
    """Build a real TemplateService on top of a mocked OpenNebula API client."""
    template_service = import_service_module(TEMPLATE_SERVICE_MODULE)
    provider = set_mocked_opennebula_provider()
    provider.session.client.templatepool.info.return_value = SimpleNamespace(
        VMTEMPLATE=api_templates
    )
    if pool_error is not None:
        provider.session.client.templatepool.info.side_effect = pool_error
    return template_service.TemplateService(provider)


def _elements_xml(values):
    return "".join(f"<{key}>{value}</{key}>" for key, value in values.items())


def template_xml(
    context=None, os=None, user_inputs=None, template_id=7, name=TEMPLATE_NAME
):
    """XML of a VM template as the OpenNebula API returns it.

    ``context``, ``os`` and ``user_inputs`` are dicts; None leaves the section
    out and an empty dict writes it empty.
    """
    sections = ""
    for section, values in (
        ("CONTEXT", context),
        ("OS", os),
        ("USER_INPUTS", user_inputs),
    ):
        if values is not None:
            sections += f"<{section}>{_elements_xml(values)}</{section}>"
    return (
        f"<VMTEMPLATE><ID>{template_id}</ID><UID>2</UID><GID>1</GID>"
        f"<UNAME>alice</UNAME><GNAME>users</GNAME><NAME>{name}</NAME>"
        f"<REGTIME>1</REGTIME><TEMPLATE><CPU>1</CPU>{sections}</TEMPLATE>"
        "</VMTEMPLATE>"
    )
