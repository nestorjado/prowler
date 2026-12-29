"""A fake, local OpenNebula XML-RPC server to run the provider end to end.

It answers the calls that the provider makes with XML documents that have
the shape that pyone 7.2.0 expects from OpenNebula 7.2 (the elements of its
bindings). The data is invented: it was not captured from a real server, so
it does not replace a validation against a real OpenNebula.

It only implements read calls. Any other method is answered with an error
and recorded, so a test can prove that the provider is read-only.

Run it by hand, from the root of the repository:

    python tests/providers/opennebula/fake_opennebula_server.py --port 2633 --one-auth ./fake_one_auth

and then, in another terminal:

    ONE_XMLRPC=http://127.0.0.1:2633/RPC2 python prowler-cli.py opennebula --credentials-file ./fake_one_auth
"""

import argparse
import hashlib
import json
import threading
from xmlrpc.server import SimpleXMLRPCRequestHandler, SimpleXMLRPCServer

OPENNEBULA_VERSION = "7.2.0"

# Credentials of the auditor. Invented: they only exist in this fake server.
AUDITOR_NAME = "oneadmin"
AUDITOR_PASSWORD = "Jx4Tq9Lm2Vw7Zc5R"
# Account without privileges: a regular user of the data, out of oneadmin
UNPRIVILEGED_NAME = "carol"
UNPRIVILEGED_PASSWORD = "Rk7Wd2Xn5Hq9Tb3M"
UNPRIVILEGED_USER_ID = 4

# Recognizable secrets of the data, so a fragment cannot appear in an output
# file by coincidence. None of them must ever reach a report or a log.
ONEADMIN_PASSWORD_HASH = hashlib.sha256(AUDITOR_PASSWORD.encode()).hexdigest()
SERVERADMIN_PASSWORD_HASH = "5e1f0c7a9b3d2e4f6a8c0b1d3f5e7a9c2b4d6f80"
# "password" is in the list of common passwords
ALICE_PASSWORD_HASH = hashlib.sha256(b"password").hexdigest()
BOB_PASSWORD_HASH = hashlib.sha256(b"Nf8Wd3Ks6Qp1Yb4H").hexdigest()
NON_EXPIRING_TOKEN = "Zq7Xw9Kp4VjT2mNb8RhLc5Dg1Fs3Ya6E"
EXPIRING_TOKEN = "Gf5Yd3Hs6WcU1nBx0PkMr8Jt2Lv4Qz7A"
TEMPLATE_CONTEXT_PASSWORD = "Bm6Rt1Xk9Wd4Hs7P"
TEMPLATE_USER_INPUT_DEFAULT = "Uy3Kc8Nz5Vq2Lf9G"
VM_CONTEXT_DB_PASSWORD = "Vd6Kq1Zr8Lm3Xp5J"
VM_CONTEXT_PRIVATE_KEY = "Pk2Hn7Bs4Tw9Mz6C"
ONEKE_VM_CONTEXT_TOKEN = "Ek9Wr4Nt7Cx2Vb5S"
ONEKE_USER_INPUT_SECRET = "Hw3Zk8Qd5Tn1Vb7C"

SECRETS = {
    "auditor password": AUDITOR_PASSWORD,
    "unprivileged user password": UNPRIVILEGED_PASSWORD,
    "oneadmin password hash": ONEADMIN_PASSWORD_HASH,
    "serveradmin password field": SERVERADMIN_PASSWORD_HASH,
    "alice password hash": ALICE_PASSWORD_HASH,
    "bob password hash": BOB_PASSWORD_HASH,
    "non-expiring token": NON_EXPIRING_TOKEN,
    "expiring token": EXPIRING_TOKEN,
    "template CONTEXT password": TEMPLATE_CONTEXT_PASSWORD,
    "template USER_INPUTS default": TEMPLATE_USER_INPUT_DEFAULT,
    "VM CONTEXT database password": VM_CONTEXT_DB_PASSWORD,
    "VM CONTEXT private key": VM_CONTEXT_PRIVATE_KEY,
    "OneKE VM CONTEXT token": ONEKE_VM_CONTEXT_TOKEN,
    "OneKE service user input": ONEKE_USER_INPUT_SECRET,
}

# Methods of the OpenNebula API that the fake server answers: all of them
# only read.
READ_ONLY_METHODS = frozenset(
    {
        "one.system.version",
        "one.user.info",
        "one.userpool.info",
        "one.hostpool.info",
        "one.vnpool.info",
        "one.templatepool.info",
        "one.vmpool.info",
        "one.vm.info",
        "one.documentpool.info",
    }
)

# Error codes of the OpenNebula API
ERROR_AUTHENTICATION = 0x0100
ERROR_AUTHORIZATION = 0x0200
ERROR_NO_EXISTS = 0x0400
ERROR_ACTION = 0x0800

ONEKE_SERVICE_ID = 5
ONEKE_PUBLIC_ADDRESS = "93.184.216.34"


# --- Data -------------------------------------------------------------------


def _token_xml(value, expiration):
    return (
        f"<LOGIN_TOKEN><TOKEN>{value}</TOKEN>"
        f"<EXPIRATION_TIME>{expiration}</EXPIRATION_TIME><EGID>-1</EGID></LOGIN_TOKEN>"
    )


def _user_xml(user_id, name, password, driver, gid, gname, groups, tokens=""):
    groups_xml = "".join(f"<ID>{group}</ID>" for group in groups)
    return (
        f"<USER><ID>{user_id}</ID><GID>{gid}</GID><GROUPS>{groups_xml}</GROUPS>"
        f"<GNAME>{gname}</GNAME><NAME>{name}</NAME><PASSWORD>{password}</PASSWORD>"
        f"<AUTH_DRIVER>{driver}</AUTH_DRIVER><ENABLED>1</ENABLED>{tokens}"
        "<TEMPLATE><TOKEN_PASSWORD>0000000000000000000000000000000000000000</TOKEN_PASSWORD>"
        "</TEMPLATE></USER>"
    )


USERS = {
    0: _user_xml(0, "oneadmin", ONEADMIN_PASSWORD_HASH, "core", 0, "oneadmin", [0]),
    1: _user_xml(
        1, "serveradmin", SERVERADMIN_PASSWORD_HASH, "server_cipher", 0, "oneadmin", [0]
    ),
    # Weak password, and a token without expiration after one with it
    2: _user_xml(
        2,
        "alice",
        ALICE_PASSWORD_HASH,
        "core",
        1,
        "users",
        [1],
        _token_xml(EXPIRING_TOKEN, 1790000000) + _token_xml(NON_EXPIRING_TOKEN, -1),
    ),
    # A regular user that was added to the oneadmin group
    3: _user_xml(3, "bob", BOB_PASSWORD_HASH, "core", 1, "users", [1, 0]),
    # A user of an external driver: the password field holds a DN
    4: _user_xml(
        4, "carol", "uid=carol,ou=people,dc=example,dc=org", "ldap", 1, "users", [1]
    ),
}


def _host_xml(host_id, name, state, cpu_usage, mem_usage):
    return (
        f"<HOST><ID>{host_id}</ID><NAME>{name}</NAME><STATE>{state}</STATE>"
        "<PREV_STATE>2</PREV_STATE><IM_MAD>kvm</IM_MAD><VM_MAD>kvm</VM_MAD>"
        "<CLUSTER_ID>0</CLUSTER_ID><CLUSTER>default</CLUSTER>"
        f"<HOST_SHARE><MEM_USAGE>{mem_usage}</MEM_USAGE><CPU_USAGE>{cpu_usage}</CPU_USAGE>"
        "<TOTAL_MEM>16000000</TOTAL_MEM><TOTAL_CPU>800</TOTAL_CPU>"
        "<MAX_MEM>16000000</MAX_MEM><MAX_CPU>800</MAX_CPU>"
        "<RUNNING_VMS>2</RUNNING_VMS></HOST_SHARE>"
        "<VMS><ID>10</ID></VMS>"
        f"<TEMPLATE><VERSION>{OPENNEBULA_VERSION}</VERSION><HYPERVISOR>kvm</HYPERVISOR>"
        "</TEMPLATE></HOST>"
    )


HOSTS = [
    _host_xml(0, "node1", 2, 200, 4000000),
    # In error state
    _host_xml(1, "node2", 3, 0, 0),
    # Monitored, with almost all its CPU assigned
    _host_xml(2, "node3", 2, 780, 4000000),
]


def _vnet_xml(vnet_id, name, address_ranges):
    return (
        f"<VNET><ID>{vnet_id}</ID><UID>0</UID><GID>0</GID><UNAME>oneadmin</UNAME>"
        f"<GNAME>oneadmin</GNAME><NAME>{name}</NAME>"
        "<PERMISSIONS><OWNER_U>1</OWNER_U><OWNER_M>1</OWNER_M><OWNER_A>0</OWNER_A>"
        "<GROUP_U>0</GROUP_U><GROUP_M>0</GROUP_M><GROUP_A>0</GROUP_A>"
        "<OTHER_U>0</OTHER_U><OTHER_M>0</OTHER_M><OTHER_A>0</OTHER_A></PERMISSIONS>"
        "<BRIDGE>br0</BRIDGE><VN_MAD>bridge</VN_MAD>"
        f"<AR_POOL>{address_ranges}</AR_POOL><TEMPLATE/></VNET>"
    )


def _ipv4_range_xml(first_ip, size, ar_id=0):
    return (
        f"<AR><AR_ID>{ar_id}</AR_ID><IP>{first_ip}</IP><SIZE>{size}</SIZE>"
        "<TYPE>IP4</TYPE></AR>"
    )


VNETS = [
    _vnet_xml(0, "private", _ipv4_range_xml("10.0.0.10", 50)),
    _vnet_xml(1, "public", _ipv4_range_xml("93.184.216.30", 8)),
    _vnet_xml(
        2,
        "ipv6-only",
        "<AR><AR_ID>0</AR_ID><SIZE>100</SIZE><TYPE>IP6</TYPE>"
        "<GLOBAL_PREFIX>2001:db8::</GLOBAL_PREFIX></AR>",
    ),
    # IPv6 only, with a prefix that is globally routable
    _vnet_xml(
        3,
        "ipv6-public",
        "<AR><AR_ID>0</AR_ID><SIZE>100</SIZE><TYPE>IP6</TYPE>"
        "<GLOBAL_PREFIX>2a00:1450:4003:80f::</GLOBAL_PREFIX></AR>",
    ),
]


def _template_xml(template_id, name, sections):
    return (
        f"<VMTEMPLATE><ID>{template_id}</ID><UID>0</UID><GID>0</GID>"
        f"<UNAME>oneadmin</UNAME><GNAME>oneadmin</GNAME><NAME>{name}</NAME>"
        f"<REGTIME>1760000000</REGTIME><TEMPLATE><CPU>1</CPU><MEMORY>512</MEMORY>"
        f"{sections}</TEMPLATE></VMTEMPLATE>"
    )


TEMPLATES = [
    _template_xml(
        0,
        "alpine-3.20",
        "<CONTEXT><NETWORK>YES</NETWORK>"
        "<SSH_PUBLIC_KEY>$USER[SSH_PUBLIC_KEY]</SSH_PUBLIC_KEY></CONTEXT>"
        "<OS><ARCH>x86_64</ARCH></OS>",
    ),
    # A password written in the CONTEXT and a default value in a user input
    _template_xml(
        1,
        "database",
        f"<CONTEXT><NETWORK>YES</NETWORK><PASSWORD>{TEMPLATE_CONTEXT_PASSWORD}</PASSWORD>"
        "</CONTEXT><USER_INPUTS>"
        f"<ROOT_PASSWORD>M|password|Root password| |{TEMPLATE_USER_INPUT_DEFAULT}"
        "</ROOT_PASSWORD></USER_INPUTS><OS><ARCH>x86_64</ARCH></OS>",
    ),
    # An operating system out of support, and empty sections
    _template_xml(2, "legacy centos 6 web", "<CONTEXT/><USER_INPUTS/>"),
]


def _nic_xml(nic_id, address, network):
    return (
        f"<NIC><IP>{address}</IP><NETWORK>{network}</NETWORK>"
        f"<NETWORK_ID>{0 if network == 'private' else 1}</NETWORK_ID>"
        f"<NIC_ID>{nic_id}</NIC_ID></NIC>"
    )


def _vm_xml(vm_id, name, context, nics, user_template=""):
    return (
        f"<VM><ID>{vm_id}</ID><UID>0</UID><GID>0</GID><UNAME>oneadmin</UNAME>"
        f"<GNAME>oneadmin</GNAME><NAME>{name}</NAME><STATE>3</STATE>"
        "<LCM_STATE>3</LCM_STATE><TEMPLATE><CPU>1</CPU><MEMORY>2048</MEMORY>"
        f"{nics}<CONTEXT>{context}</CONTEXT></TEMPLATE>"
        f"<USER_TEMPLATE>{user_template}</USER_TEMPLATE></VM>"
    )


def _oneke_vm_xml(vm_id, role, index, nics):
    return _vm_xml(
        vm_id,
        f"{role}_{index}_(service_{ONEKE_SERVICE_ID})",
        "<NETWORK>YES</NETWORK>"
        f"<ONEKE_JOIN_TOKEN>{ONEKE_VM_CONTEXT_TOKEN}</ONEKE_JOIN_TOKEN>",
        nics,
        f"<SERVICE_ID>{ONEKE_SERVICE_ID}</SERVICE_ID><ROLE_NAME>{role}</ROLE_NAME>",
    )


VMS = {
    # The nodes of the OneKE cluster. Only the vnf node should have an
    # interface in the public network: the worker has one by mistake.
    10: _oneke_vm_xml(
        10, "vnf", 0, _nic_xml(0, "93.184.216.31", "public") + _nic_xml(1, "10.0.0.10", "private")
    ),
    11: _oneke_vm_xml(11, "master", 0, _nic_xml(0, "10.0.0.11", "private")),
    12: _oneke_vm_xml(
        12,
        "worker",
        0,
        _nic_xml(0, "10.0.0.12", "private") + _nic_xml(1, ONEKE_PUBLIC_ADDRESS, "public"),
    ),
    # A VM with secrets written in its CONTEXT
    42: _vm_xml(
        42,
        "db-server",
        "<NETWORK>YES</NETWORK>"
        f"<DB_PASSWORD>{VM_CONTEXT_DB_PASSWORD}</DB_PASSWORD>"
        f"<SSH_PRIVATE_KEY>{VM_CONTEXT_PRIVATE_KEY}</SSH_PRIVATE_KEY>",
        _nic_xml(0, "10.0.0.42", "private"),
    ),
    # A VM whose CONTEXT only refers to values kept elsewhere
    43: _vm_xml(
        43,
        "web-server",
        "<NETWORK>YES</NETWORK><DB_PASSWORD>$DB_PASSWORD</DB_PASSWORD>",
        _nic_xml(0, "10.0.0.43", "private"),
    ),
}


def _service_node(vm_id, role, index):
    return {
        "deploy_id": vm_id,
        "vm_info": {
            "VM": {
                "ID": str(vm_id),
                "UID": "0",
                "GID": "0",
                "UNAME": "oneadmin",
                "GNAME": "oneadmin",
                "NAME": f"{role}_{index}_(service_{ONEKE_SERVICE_ID})",
            }
        },
    }


def _service_role(name, vm_ids):
    return {
        "name": name,
        "state": 2,
        "type": "vm",
        "cardinality": len(vm_ids),
        "template_id": 0,
        "on_hold": False,
        "min_vms": 1,
        "elasticity_policies": [],
        "scheduled_policies": [],
        "template_contents": {},
        "nodes": [
            _service_node(vm_id, name, index) for index, vm_id in enumerate(vm_ids)
        ],
        "last_vmname": len(vm_ids),
    }


# Body of a running service, after the example of "OneFlow Services
# Management" of the OpenNebula 7.2 documentation, with the roles of OneKE.
ONEKE_SERVICE_BODY = {
    "name": "Service OneKE 1.33",
    "description": "",
    "state": 2,
    "deployment": "straight",
    "roles": [
        _service_role("vnf", [10]),
        _service_role("master", [11]),
        _service_role("worker", [12]),
        _service_role("storage", []),
    ],
    "shutdown_action": "terminate-hard",
    "on_hold": False,
    "ready_status_gate": True,
    "automatic_deletion": False,
    "registration_time": 1728498178,
    "start_time": 1728498179,
    "networks_values": [{"Public": {"id": "1"}}, {"Private": {"id": "0"}}],
    "user_inputs_values": {"ONEAPP_K8S_EXTRA_SANS": ONEKE_USER_INPUT_SECRET},
    "log": [{"timestamp": 1728498185, "severity": "I", "message": "New state: RUNNING"}],
}

# Another OneFlow service, which is not a OneKE cluster
OTHER_SERVICE_BODY = {
    "name": "web application",
    "state": 2,
    "deployment": "straight",
    "roles": [_service_role("frontend", [43])],
}


def _document_xml(document_id, name, body, permissions):
    names = ("OWNER_U", "OWNER_M", "OWNER_A", "GROUP_U", "GROUP_M", "GROUP_A")
    names += ("OTHER_U", "OTHER_M", "OTHER_A")
    permissions_xml = "".join(
        f"<{key}>{bit}</{key}>" for key, bit in zip(names, permissions)
    )
    return (
        f"<DOCUMENT><ID>{document_id}</ID><UID>0</UID><GID>0</GID>"
        f"<UNAME>oneadmin</UNAME><GNAME>oneadmin</GNAME><NAME>{name}</NAME>"
        f"<TYPE>100</TYPE><PERMISSIONS>{permissions_xml}</PERMISSIONS>"
        f"<TEMPLATE><BODY><![CDATA[{json.dumps(body)}]]></BODY></TEMPLATE></DOCUMENT>"
    )


# Documents by type: 100 holds the OneFlow services
DOCUMENTS = {
    100: [
        _document_xml(4, "web application", OTHER_SERVICE_BODY, "110000000"),
        # Any user of OpenNebula can use (read) the cluster
        _document_xml(
            ONEKE_SERVICE_ID, "Service OneKE 1.33", ONEKE_SERVICE_BODY, "110100100"
        ),
    ]
}


# --- Server -----------------------------------------------------------------


def _ok(body):
    return [True, body, 0]


def _error(message, code):
    return [False, message, code]


class FakeOpenNebula:
    """The answers of the fake server, and the record of the calls received."""

    def __init__(self, denied_methods=()):
        # Methods answered with an authorization error, as OpenNebula does
        # with a user that has no permission over a resource
        self.denied_methods = frozenset(denied_methods)
        self.calls = []
        self._lock = threading.Lock()

    def _dispatch(self, method, params):
        with self._lock:
            self.calls.append(method)
        if method not in READ_ONLY_METHODS:
            return _error(f"[{method}] Method not available in the fake server.", ERROR_ACTION)
        session = params[0] if params else None
        if session == f"{UNPRIVILEGED_NAME}:{UNPRIVILEGED_PASSWORD}":
            return self._answer_unprivileged(method, params[1:])
        if session != f"{AUDITOR_NAME}:{AUDITOR_PASSWORD}":
            return _error(
                f"[{method}] User couldn't be authenticated, aborting call.",
                ERROR_AUTHENTICATION,
            )
        if method in self.denied_methods:
            return _error(
                f"[{method}] User [0] : Not authorized to perform the action.",
                ERROR_AUTHORIZATION,
            )
        handler = getattr(self, method.replace("one.", "").replace(".", "_"))
        return handler(*params[1:])

    def _answer_unprivileged(self, method, params):
        """Answer the account without privileges.

        The lists are cut without any error (H025): the account only gets its
        own user. The exact content of the lists is invented.
        """
        if method == "one.system.version":
            return self.system_version()
        if method == "one.user.info" and params[0] in (-1, UNPRIVILEGED_USER_ID):
            return _ok(USERS[UNPRIVILEGED_USER_ID])
        if method == "one.userpool.info":
            return _ok(f"<USER_POOL>{USERS[UNPRIVILEGED_USER_ID]}</USER_POOL>")
        empty_pools = {
            "one.hostpool.info": "HOST_POOL",
            "one.vnpool.info": "VNET_POOL",
            "one.templatepool.info": "VMTEMPLATE_POOL",
            "one.vmpool.info": "VM_POOL",
            "one.documentpool.info": "DOCUMENT_POOL",
        }
        if method in empty_pools:
            return _ok(f"<{empty_pools[method]}></{empty_pools[method]}>")
        return _error(
            f"[{method}] User [{UNPRIVILEGED_USER_ID}] : Not authorized to "
            "perform the action.",
            ERROR_AUTHORIZATION,
        )

    @property
    def methods_called(self):
        with self._lock:
            return sorted(set(self.calls))

    def system_version(self):
        return _ok(OPENNEBULA_VERSION)

    def user_info(self, user_id, *_):
        # -1 is the user of the session
        if user_id == -1:
            user_id = 0
        if user_id not in USERS:
            return _error(f"[one.user.info] Error getting user [{user_id}].", ERROR_NO_EXISTS)
        return _ok(USERS[user_id])

    def userpool_info(self, *_):
        return _ok(f"<USER_POOL>{''.join(USERS.values())}</USER_POOL>")

    def hostpool_info(self, *_):
        return _ok(f"<HOST_POOL>{''.join(HOSTS)}</HOST_POOL>")

    def vnpool_info(self, *_):
        return _ok(f"<VNET_POOL>{''.join(VNETS)}</VNET_POOL>")

    def templatepool_info(self, *_):
        return _ok(f"<VMTEMPLATE_POOL>{''.join(TEMPLATES)}</VMTEMPLATE_POOL>")

    def vmpool_info(self, *_):
        return _ok(f"<VM_POOL>{''.join(VMS.values())}</VM_POOL>")

    def vm_info(self, vm_id, *_):
        if vm_id not in VMS:
            return _error(f"[one.vm.info] Error getting virtual machine [{vm_id}].", ERROR_NO_EXISTS)
        return _ok(VMS[vm_id])

    def documentpool_info(self, _filter, _start, _end, document_type, *_):
        documents = DOCUMENTS.get(document_type, [])
        return _ok(f"<DOCUMENT_POOL>{''.join(documents)}</DOCUMENT_POOL>")


class _RequestHandler(SimpleXMLRPCRequestHandler):
    rpc_paths = ("/", "/RPC2")


def start_server(host="127.0.0.1", port=0, denied_methods=()):
    """Start the fake server in a background thread.

    Returns the server (stop it with ``shutdown()`` and ``server_close()``),
    the object that records the calls and the endpoint of the API.
    """
    opennebula = FakeOpenNebula(denied_methods)
    server = SimpleXMLRPCServer(
        (host, port), requestHandler=_RequestHandler, logRequests=False, allow_none=True
    )
    server.register_instance(opennebula)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    endpoint = f"http://{host}:{server.server_address[1]}/RPC2"
    return server, opennebula, endpoint


def write_one_auth(path):
    """Write the credentials of the fake server in the one_auth format."""
    with open(path, "w", encoding="utf-8") as file:
        file.write(f"{AUDITOR_NAME}:{AUDITOR_PASSWORD}\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2633)
    parser.add_argument(
        "--one-auth",
        metavar="FILE",
        help="write the credentials of the fake server in this file (one_auth format)",
    )
    parser.add_argument(
        "--deny",
        metavar="METHOD",
        nargs="*",
        default=[],
        help="methods answered with an authorization error (e.g. one.hostpool.info)",
    )
    arguments = parser.parse_args()

    server, opennebula, endpoint = start_server(
        arguments.host, arguments.port, arguments.deny
    )
    print(f"Fake OpenNebula {OPENNEBULA_VERSION} listening on {endpoint}")
    if arguments.one_auth:
        write_one_auth(arguments.one_auth)
        print(f"Credentials written to {arguments.one_auth}")
        print(
            f"Run: ONE_XMLRPC={endpoint} python prowler-cli.py opennebula "
            f"--credentials-file {arguments.one_auth}"
        )
    print("Press Ctrl+C to stop.")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
        print(f"Methods called: {', '.join(opennebula.methods_called) or 'none'}")


if __name__ == "__main__":
    main()
