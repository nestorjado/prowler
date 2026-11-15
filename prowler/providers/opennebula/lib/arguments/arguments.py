def init_parser(self):
    """Init the Opennebula Provider CLI parser"""
    open_parser = self.subparsers.add_parser(
        "opennebula", parents=[self.common_providers_parser], help="Opennebula Provider"
    )
    
    # Authentication and Configuration
    open_auth_subparser = open_parser.add_argument_group(
        "Authentication and Configuration"
    )
    open_auth_subparser.add_argument(
        "--credentials-file",
        nargs="?",
        metavar="FILE_PATH",
        help=(
            "Path to the credentials file to connect with the OpenNebula API. "
            "Either a one_auth file (a single line with username:password; the "
            "endpoint is taken from the ONE_XMLRPC environment variable or is "
            "http://localhost:2633/RPC2) or an INI file with an [opennebula] "
            "section and the keys endpoint, username and auth_token. If not "
            "provided, the file is the one of the ONE_AUTH environment variable "
            "or ~/.one/one_auth"
        ),
        default=None,
    )

