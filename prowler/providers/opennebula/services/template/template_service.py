from pydantic import BaseModel, Field
from prowler.providers.opennebula.lib.service.service import ApiText, OpennebulaService, describe_error
from prowler.lib.logger import logger

class TemplateService(OpennebulaService):
    def __init__(self, provider):
        super().__init__(provider)
        self.templates: list[Template] = []
        self.__get_templates__()

    def __get_templates__(self):
        try:
            template_pool = self.client.templatepool.info(-2, -1, -1, -1)
            for tmpl in template_pool.VMTEMPLATE:
                template_raw = getattr(tmpl.TEMPLATE, "_attributes", tmpl.TEMPLATE)
                # An empty section is returned as None
                context = template_raw.get("CONTEXT") or {}
                user_inputs = template_raw.get("USER_INPUTS") or {}
                os_data = template_raw.get("OS") or {}

                self.templates.append(Template(
                    id=tmpl.ID,
                    name=tmpl.NAME,
                    uname=tmpl.UNAME,
                    gname=tmpl.GNAME,
                    context=context,
                    user_inputs=user_inputs,
                    os=os_data,
                    template_raw=template_raw
                ))
        except Exception as error:
            logger.error(f"Error al obtener plantillas de VM: {describe_error(error)}")

class Template(BaseModel):
    # The API binding returns the ID as a number
    id: ApiText
    name: str
    uname: str
    gname: str
    # May hold secrets (CONTEXT values, defaults of USER_INPUTS): used by the
    # checks, but kept out of dict() and repr() so they never reach the report
    # resource, the output files or the logs.
    context: dict = Field(exclude=True, repr=False)
    user_inputs: dict = Field(exclude=True, repr=False)
    os: dict
    template_raw: dict = Field(exclude=True, repr=False)
