from prowler.providers.opennebula.exceptions.exceptions import (
    OpennebulaBaseException,
    OpennebulaCredentialsError,
    OpennebulaError,
)

DEFAULT_CREDENTIALS_MESSAGE = (
    "An error occurred in the credentials file of the Opennebula provider."
)
DEFAULT_ERROR_MESSAGE = "An error occurred in the Opennebula provider."


class TestOpennebulaExceptions:
    def test_default_message(self):
        error = OpennebulaCredentialsError()

        assert error.code == 9005
        assert error.message == DEFAULT_CREDENTIALS_MESSAGE
        assert f"[9005]: {DEFAULT_CREDENTIALS_MESSAGE}" in str(error)

    def test_custom_message(self):
        error = OpennebulaCredentialsError(message="The file has no user name.")

        assert error.message == "The file has no user name."
        assert "The file has no user name." in str(error)
        assert error.remediation

    # The message given to one error was written in the table of the class,
    # so every later error of the same type carried it.
    def test_custom_message_does_not_reach_the_next_error(self):
        OpennebulaCredentialsError(message="The file has no user name.")

        error = OpennebulaCredentialsError()

        assert error.message == DEFAULT_CREDENTIALS_MESSAGE
        assert "user name" not in str(error)

    def test_custom_message_does_not_change_the_table_of_the_class(self):
        OpennebulaError(message="First error.")
        OpennebulaError(message="Second error.")

        table = OpennebulaBaseException.Opennebula_ERROR_CODES
        assert table[(9004, "OpennebulaError")]["message"] == DEFAULT_ERROR_MESSAGE

    def test_original_exception_is_kept(self):
        original = ValueError("boom")

        error = OpennebulaError(original_exception=original)

        assert error.original_exception is original
        assert error.message == DEFAULT_ERROR_MESSAGE
