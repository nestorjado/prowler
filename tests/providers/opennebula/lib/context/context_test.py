import pytest

from prowler.providers.opennebula.lib.context.context import (
    embedded_secret_keys,
    is_sensitive_key,
)

SECRET = "Tz6Qm3Xb9Kd2Wn5R"


class TestIsSensitiveKey:
    # The keys that the two checks had, each in its own list
    @pytest.mark.parametrize(
        "key",
        [
            "PASSWORD",
            "PASSWORD_BASE64",
            "SSH_PRIVATE_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_ACCESS_KEY_ID",
            "DB_PASSWORD",
            "API_KEY",
            "SECRET_KEY",
        ],
    )
    def test_keys_of_the_previous_lists(self, key):
        assert is_sensitive_key(key)

    @pytest.mark.parametrize(
        "key",
        [
            "ROOT_PASSWORD",
            "MYSQL_ROOT_PASSWD",
            "ONEGATE_TOKEN",
            "ONEKE_JOIN_TOKEN",
            "ONEAPP_K8S_TOKEN",
            "ONEAPP_VNF_HAPROXY_HTPASSWD",
            "CLIENT_SECRET",
            "TLS_PRIVATE_KEY",
            "ONEKE_KUBECONFIG",
            "REGISTRY_CREDENTIALS",
            "password",
            "Db_Password",
        ],
    )
    def test_keys_recognized_by_a_pattern(self, key):
        assert is_sensitive_key(key)

    @pytest.mark.parametrize(
        "key",
        [
            "NETWORK",
            "SSH_PUBLIC_KEY",
            "HOSTNAME",
            "ETH0_IP",
            "USERNAME",
            "ONEAPP_K8S_EXTRA_SANS",
            "KEYMAP",
            "",
        ],
    )
    def test_keys_that_are_not_sensitive(self, key):
        assert not is_sensitive_key(key)

    def test_key_that_is_not_text(self):
        assert not is_sensitive_key(None)
        assert not is_sensitive_key(7)


class TestEmbeddedSecretKeys:
    def test_literal_values_are_reported_by_key(self):
        context = {"NETWORK": "YES", "DB_PASSWORD": SECRET, "API_KEY": SECRET}

        assert embedded_secret_keys(context) == ["DB_PASSWORD", "API_KEY"]

    def test_the_values_are_never_returned(self):
        assert SECRET not in str(embedded_secret_keys({"PASSWORD": SECRET}))

    def test_references_to_other_values_are_not_secrets(self):
        context = {"PASSWORD": "$USER[PASSWORD]", "DB_PASSWORD": "$DB_PASSWORD"}

        assert embedded_secret_keys(context) == []

    def test_empty_values_are_not_secrets(self):
        assert embedded_secret_keys({"PASSWORD": "", "API_KEY": None, "TOKEN": " "}) == []

    # TOKEN = "YES" asks OpenNebula for a OneGate token: it is a switch
    def test_switches_are_not_secrets(self):
        context = {"TOKEN": "YES", "REPORT_READY": "YES", "ONEGATE_TOKEN": "no"}

        assert embedded_secret_keys(context) == []

    def test_token_with_a_value_is_a_secret(self):
        assert embedded_secret_keys({"TOKEN": SECRET}) == ["TOKEN"]

    # A value that is not text must not make the check fail
    def test_values_that_are_not_text(self):
        context = {"PASSWORD": {"NESTED": SECRET}, "API_KEY": 12345, "DB_PASSWORD": SECRET}

        assert embedded_secret_keys(context) == ["PASSWORD", "API_KEY", "DB_PASSWORD"]

    def test_context_that_is_not_a_dict(self):
        assert embedded_secret_keys(None) == []
        assert embedded_secret_keys("PASSWORD=x") == []
        assert embedded_secret_keys({}) == []
