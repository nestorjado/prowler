import os
import pyone
from configparser import ConfigParser
from configparser import Error as ConfigParserError
from typing import Optional
from prowler.config.config import load_and_validate_config_file
from prowler.lib.logger import logger
from prowler.lib.utils.utils import print_boxes
from prowler.providers.common.models import Audit_Metadata
from prowler.providers.common.provider import Provider
from prowler.providers.opennebula.models import (
    OpennebulaSession,
    OpennebulaIdentity,
    OpennebulaOutputOptions
)
from prowler.providers.opennebula.exceptions.exceptions import OpennebulaError, OpennebulaCredentialsError
from prowler.providers.opennebula.lib.mutelist.mutelist import OpennebulaMutelist
from colorama import Fore

# Same names and defaults as the OpenNebula command line tools
ONE_AUTH_VARIABLE = "ONE_AUTH"
ONE_XMLRPC_VARIABLE = "ONE_XMLRPC"
DEFAULT_ONE_AUTH_FILE = "~/.one/one_auth"
DEFAULT_ENDPOINT = "http://localhost:2633/RPC2"

# ID of the administrators group: its users see every resource
ONEADMIN_GROUP_ID = 0


class OpennebulaProvider(Provider):
    _type: str = "opennebula"
    _identity: OpennebulaIdentity
    _session: OpennebulaSession
    _audit_config: dict
    _output_options: OpennebulaOutputOptions
    _mutelist: dict
    audit_metadata: Audit_Metadata

    def __init__(
        self, 
        credentials_file: str = None,
        config_file: str = None,
        mutelist_path: str = None,
        mutelist_content: dict = None,
    ):
        """
        Initializes the OpennebulaProvider instance.
        Args:
            arguments (dict): A dictionary containing configuration arguments.
        """
        logger.info("Setting Opennebula provider...")
        
        # Set up the session
        self._session = self.setup_session(credentials_file)
        self.test_connection(self.session.client)
        
        # Set the identity
        self._identity = self.set_identity()
        
        # Set the output options
        self._output_options = OpennebulaOutputOptions(
            None,
            {},
            self.identity
        )
        
        # Set provider configuration: the "opennebula" section of the
        # configuration file. Empty when there is no file or no section; the
        # checks then use their built-in defaults.
        self._audit_config = {}
        if config_file:
            self._audit_config = (
                load_and_validate_config_file(self._type, config_file) or {}
            )

        # Mutelist
        self._mutelist = OpennebulaMutelist(
            account_name=self.identity.user_name,
            mutelist_path=mutelist_path or "",
            mutelist_content=mutelist_content or {},
        )

        Provider.set_global_provider(self)

    @property
    def identity(self):
        return self._identity

    @property
    def session(self):
        return self._session

    @property
    def type(self):
        return self._type

    @property
    def audit_config(self):
        return self._audit_config
        
    @property
    def output_options(self):
        return self._output_options

    @property
    def mutelist(self):
        return self._mutelist

    @staticmethod
    def setup_session(
        credentials_file: str = None
    ) -> OpennebulaSession:
        """
        Sets up the Opennebula session.
        
        Args:
            credentials_file (str): Path to the credentials file.
            
        Returns:
            OpennebulaSessionModel: Session credentials for Opennebula.
        """
        try:
            endpoint, username, auth_token = OpennebulaProvider.read_credentials(
                credentials_file
            )
            # Create Opennebula client
            client = pyone.OneServer(endpoint, f"{username}:{auth_token}")
            return OpennebulaSession(
                client=client,
                endpoint=endpoint,
                username=username,
                auth_token=auth_token
            )
        except Exception as e:
            # Never include str(e): the parser errors quote lines of the file,
            # which may be the credentials themselves.
            raise OpennebulaCredentialsError(
                message=(
                    f"Error reading credentials file ({type(e).__name__}). "
                    "Expected either a one_auth file (a single line with "
                    "username:password) or an INI file with an [opennebula] "
                    "section and the keys endpoint, username and auth_token."
                )
            ) from None

    @staticmethod
    def read_credentials(credentials_file: str = None) -> tuple:
        """
        Reads the endpoint, the user name and the secret of the session.

        Two formats are accepted (H020):
        - An INI file with an [opennebula] section and the keys endpoint,
          username and auth_token.
        - The one_auth file of the OpenNebula tools: a single line with
          username:password (or username:token). The endpoint is then taken
          from the ONE_XMLRPC environment variable or, if it is not set, it
          is the default of the OpenNebula tools.

        Without a path, the file is the one of the OpenNebula tools: the
        ONE_AUTH environment variable or, if it is not set, ~/.one/one_auth.

        Args:
            credentials_file (str): Path to the credentials file.

        Returns:
            tuple: endpoint, user name and secret.
        """
        path = os.path.expanduser(
            credentials_file or os.environ.get(ONE_AUTH_VARIABLE) or DEFAULT_ONE_AUTH_FILE
        )
        with open(path, "r", encoding="utf-8") as file:
            content = file.read()

        config = ConfigParser(interpolation=None)
        try:
            config.read_string(content)
            is_ini = config.has_section("opennebula")
        except ConfigParserError:
            is_ini = content.lstrip().startswith("[")
            if is_ini:
                # A broken INI file: do not try to read it as one_auth
                raise ValueError("invalid INI file") from None

        if is_ini:
            return (
                config.get("opennebula", "endpoint"),
                config.get("opennebula", "username"),
                config.get("opennebula", "auth_token"),
            )

        lines = [line.strip() for line in content.splitlines() if line.strip()]
        if not lines or ":" not in lines[0]:
            raise ValueError("invalid one_auth file")
        username, auth_token = lines[0].split(":", 1)
        if not username or not auth_token:
            raise ValueError("invalid one_auth file")
        endpoint = os.environ.get(ONE_XMLRPC_VARIABLE) or DEFAULT_ENDPOINT
        return endpoint, username, auth_token

    def print_credentials(self):
        """Print the provider's credentials information."""
        credentials = [
            f"{k}: {Fore.YELLOW}{v}{Fore.RESET}"
            for k, v in self.identity.__dict__.items()
            if k != "group_ids"
        ]
        print_boxes(credentials, "Opennebula Credentials")

    @staticmethod
    def test_connection(client: pyone.OneServer):
        """Test the connection to the Opennebula API."""
        try:
            client.system.version()
            logger.info("Connection to Opennebula API successful.")
        except Exception as e:
            logger.error("Connection to Opennebula API failed.")
            raise OpennebulaError(original_exception=e)
    
    def set_identity(self) -> OpennebulaIdentity:
        """Set the identity of the Opennebula provider."""
        identity = self.session.client.user.info(-1),
        user_id = identity[0].get_ID()
        user_name = identity[0].get_NAME()
        group_id = identity[0].get_GID()
        group_name = identity[0].get_GNAME()
        return OpennebulaIdentity(
            user_id=user_id,
            user_name=user_name,
            group_id=group_id,
            group_name=group_name,
            group_ids=self.read_group_ids(identity[0])
        ) 

    @staticmethod
    def read_group_ids(user) -> Optional[list]:
        """
        IDs of the groups of a user, the primary one and the secondary ones.

        Returns None when they are not known. Without the list of groups, a
        secondary oneadmin group cannot be ruled out, so the primary group
        alone is only enough when it is oneadmin (H025).
        """
        try:
            primary = int(user.GID)
            if primary == ONEADMIN_GROUP_ID:
                secondary = []
            else:
                secondary = [int(group) for group in user.GROUPS.ID]
                if not secondary:
                    return None
        except (AttributeError, TypeError, ValueError):
            return None
        return sorted({primary, *secondary})

    # --- Contrato de proveedor dinamico (Prowler >= 5.4x): sustituye los 'elif' del nucleo ---
    sdk_only = True  # solo CLI/SDK; no se expone en la Prowler App (API/UI)

    @classmethod
    def from_cli_args(cls, arguments, fixer_config):
        return cls(
            credentials_file=getattr(arguments, "credentials_file", None),
            config_file=getattr(arguments, "config_file", None),
            mutelist_path=getattr(arguments, "mutelist_file", None),
        )

    def get_output_options(self, arguments, bulk_checks_metadata):
        return OpennebulaOutputOptions(arguments, bulk_checks_metadata, self.identity)

    def get_stdout_detail(self, finding) -> str:
        return getattr(finding, "location", "") or "global"

    def get_summary_entity(self) -> tuple:
        return ("OpenNebula user", self.identity.user_name)

    def get_finding_output_data(self, check_output) -> dict:
        return {
            "auth_method": "core",
            "account_uid": self.identity.user_id,
            "account_name": self.identity.user_name,
            "resource_name": check_output.resource_name,
            "resource_uid": check_output.resource_id,
            "region": "global",
        }

    def get_html_assessment_summary(self) -> str:
        return (
            '<div class="col-md-2"><div class="card"><div class="card-header">'
            "OpenNebula Assessment Summary</div>"
            '<ul class="list-group list-group-flush"><li class="list-group-item">'
            f"<b>User:</b> {self.identity.user_name} (ID {self.identity.user_id})"
            "</li></ul></div></div>"
        )
