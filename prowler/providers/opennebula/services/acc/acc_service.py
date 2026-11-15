from pydantic import BaseModel, Field
from prowler.providers.opennebula.lib.service.service import ApiText, OpennebulaService, describe_error
from prowler.lib.logger import logger
import hashlib
import os

COMMON_PASSWORDS_FILE = "10-million-password-list-top-1000000.txt"


class ACCService(OpennebulaService):
    def __init__(self, provider):
        super().__init__(provider)
        self.users : list[User] = []
        # Loaded on first use: only acc_weak_credentials needs the dictionary,
        # and reading it takes seconds and more than 100 MB of memory.
        self._common_password_hashes = None
        self.__get_users__()
        self.__get_user_tokens__()

    def _load_common_password_hashes_(self, file):
        basedir = os.path.dirname(os.path.abspath(__file__))
        filepath = os.path.join(basedir, file)
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as file:
            return {hashlib.sha256(line.strip().encode()).hexdigest() for line in file}

    def is_password_in_common_list(self, user) -> bool:
        """
        Check if the password hash of the user is the hash of a common password.
        The dictionary of common passwords is loaded the first time it is needed.
        """
        if self._common_password_hashes is None:
            self._common_password_hashes = self._load_common_password_hashes_(
                COMMON_PASSWORDS_FILE
            )
        return user.password in self._common_password_hashes

    def __get_users__(self):
        """
        Get users from OpenNebula
        """
        try:
            userpool = self.client.userpool.info()
            api_users = getattr(userpool, "USER", None) or []
        except Exception as error:
            self.record_unread("the users", error)
            return

        for user in api_users:
            # One user that cannot be read must not hide the others
            try:
                self.users.append(User(
                    id=user.ID,
                    gid=user.GROUPS.ID,
                    name=user.NAME,
                    password=user.PASSWORD,
                    group=user.GNAME,
                    auth_driver=user.AUTH_DRIVER,
                    enabled=user.ENABLED,
                    tokens=[]
                ))
            except Exception as error:
                self.record_unread(f"user {getattr(user, 'ID', '?')}", error)

    @staticmethod
    def __expiration_as_int__(expiration_time):
        """
        Expiration time of a token as an int, whatever type the API binding
        returns (H016). None when it is missing or cannot be read: the token is
        kept, so the check can report it instead of hiding it.
        """
        try:
            return int(expiration_time)
        except (TypeError, ValueError):
            return None

    def __get_user_tokens__(self):
        """
        Retrieve login tokens for each user
        """
        for user in self.users:
            try:
                user_info = self.client.user.info(int(user.id))
                tokens = []
                if hasattr(user_info, "LOGIN_TOKEN"):
                    login_tokens = user_info.LOGIN_TOKEN
                    # The API returns a single object when the user has only one token
                    if not isinstance(login_tokens, list):
                        login_tokens = [login_tokens]
                    for token in login_tokens:
                        tokens.append({
                            "value": token.TOKEN,
                            "expiration": self.__expiration_as_int__(
                                getattr(token, "EXPIRATION_TIME", None)
                            )
                        })
                user.tokens = tokens
            except Exception as error:
                # The tokens are unknown, which is not the same as having none
                user.tokens_read = False
                logger.error(f"Error obteniendo tokens del usuario {user.name}: {describe_error(error)}")

class User(BaseModel):
    id: ApiText
    gid: list
    name: str
    # Secrets: used by the checks, but kept out of dict() and repr() so they
    # never reach the report resource, the output files or the logs.
    password: str = Field(exclude=True, repr=False)
    group: str
    auth_driver: str
    enabled: bool
    tokens: list[dict] = Field(exclude=True, repr=False)
    # False when the tokens of the user could not be read (H022). State of
    # the scan, not data of the user: kept out of the report resource.
    tokens_read: bool = Field(default=True, exclude=True)
