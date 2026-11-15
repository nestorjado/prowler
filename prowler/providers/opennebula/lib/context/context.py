"""Secrets written in the CONTEXT section of a VM or of a VM template.

The CONTEXT section holds the values that OpenNebula gives to a VM when it
boots. A secret written there as a literal value can be read by every user
with the use right over the VM or the template. This module is the single
place that says which keys are sensitive: the checks of templates and of VMs
share it.
"""

from typing import Any

# A key is sensitive when its name contains one of these words. They cover
# passwords (PASSWORD, DB_PASSWORD, PASSWORD_BASE64, *_HTPASSWD), tokens (API
# and join tokens, such as the ones of a Kubernetes cluster), private keys
# and access keys (SSH_PRIVATE_KEY, API_KEY, AWS_ACCESS_KEY_ID,
# AWS_SECRET_ACCESS_KEY, SECRET_KEY), credentials and kubeconfig files.
SENSITIVE_KEY_WORDS = (
    "PASSWORD",
    "PASSWD",
    "SECRET",
    "TOKEN",
    "PRIVATE_KEY",
    "API_KEY",
    "ACCESS_KEY",
    "CREDENTIAL",
    "KUBECONFIG",
)

# A value that starts like this refers to a value kept elsewhere (the user
# template, a user input...) and is filled in by OpenNebula: not a literal.
REFERENCE_PREFIX = "$"
# Values of a switch, such as TOKEN = "YES" (which asks for a OneGate token)
SWITCH_VALUES = frozenset({"YES", "NO"})


def is_sensitive_key(key: Any) -> bool:
    """Tell if the name of a CONTEXT key says that its value is a secret."""
    if not isinstance(key, str):
        return False
    name = key.upper()
    return any(word in name for word in SENSITIVE_KEY_WORDS)


def is_literal_value(value: Any) -> bool:
    """Tell if a CONTEXT value is written as is, instead of being empty, a
    reference to another value or a switch."""
    if value is None:
        return False
    if not isinstance(value, str):
        # A number or a nested section: something is written there
        return bool(value) or value == 0
    text = value.strip()
    if not text or text.startswith(REFERENCE_PREFIX):
        return False
    return text.upper() not in SWITCH_VALUES


def embedded_secret_keys(context: Any) -> list:
    """Names of the sensitive keys of a CONTEXT that hold a literal value.

    Only the names are returned, in the order of the CONTEXT: a value must
    never reach a message, a report or a log.
    """
    if not isinstance(context, dict):
        return []
    return [
        key
        for key, value in context.items()
        if is_sensitive_key(key) and is_literal_value(value)
    ]
