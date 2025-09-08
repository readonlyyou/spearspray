import logging
from datetime import timedelta
from typing import Dict, List, Iterable

import ldap3
from ldap3.core.exceptions import LDAPException

from spearspray.utils.constants import GREEN, RED, YELLOW, RESET

class Ldap:
    SCALAR_ATTRS = {
        "name", "sAMAccountName",  "whenCreated",
        "badPwdCount", "pwdLastSet", "msDS-ResultantPSO"
    }

    def __init__(self, target, domain, username, password, ssl, page_size):
        self.target = target
        self.domain = domain
        self.username = username
        self.password = password
        self.use_ssl = ssl 
        self.page_size = page_size
        
        self.log = logging.getLogger(__name__)
        self.port = 636 if ssl else 389
        self.base_dn = self._get_basedn_from_domain()

    def _get_basedn_from_domain(self) -> str:
        return ','.join(f'DC={part}' for part in self.domain.split('.'))

    def _login(self) -> ldap3.Connection:  
        server = ldap3.Server(self.target, self.port, self.use_ssl, ldap3.ALL)
        user = f"{self.domain}\\{self.username}"
        try:
            conn = ldap3.Connection(server, user, self.password, authentication=ldap3.NTLM, auto_bind=True)
            return conn
        except ldap3.core.exceptions.LDAPBindError as exc:
            self.log.error(f"{RED}[-]{RESET} Ошибка при bind: {exc}")
            return None
        except Exception as exc:
            self.log.error(f"{RED}[-]{RESET} Неожиданная ошибка: {exc}")
            return None

    def connect_via_credentials(self) -> ldap3.Connection:
        if self.use_ssl:
            try:
                self.log.info("[!] Используется SSL соединение.")
                ldap_connection = self._login()
                if ldap_connection and ldap_connection.bound:
                    self.log.info(f"{GREEN}[+]{RESET} LDAPS - Успешный вход.")
                    return ldap_connection
                else:
                    self.log.error(f"{RED}[-]{RESET} Не удалось выполнить LDAPS bind.")
            except Exception as exc:
                self.log.error(f"{RED}[-]{RESET} Ошибка при LDAPS соединении: {exc}")

        try:
            ldap_connection = self._login()
            if ldap_connection and ldap_connection.bound:
                self.log.info(f"{GREEN}[+]{RESET} LDAP - Успешный вход.")
                return ldap_connection
            else:
                self.log.error(f"{RED}[-]{RESET} Не удалось выполнить LDAP bind.")
        except ldap3.core.exceptions.LDAPBindError as exc:
            if "strongerAuthRequired" in str(exc):
                self.log.info("[!] Сервер требует SSL, повторная попытка c LDAPS.")
                self.use_ssl = True
                self.port = 636
                try:
                    ldap_connection = self._login()
                    if ldap_connection and ldap_connection.bound:
                        self.log.info(f"{GREEN}[+]{RESET} LDAPS - Успешный вход.")
                        return ldap_connection
                    else:
                        self.log.error(f"{RED}[-]{RESET} Не удалось выполнить LDAPS bind.")
                except Exception as exc2:
                    self.log.error(f"{RED}[-]{RESET} Ошибка при LDAPS соединении: {exc2}")
            else:
                self.log.error(f"{RED}[-]{RESET} Ошибка при LDAP соединении: {exc}")

    def close_connection(self, ldap_connection: ldap3.Connection) -> None:
        if ldap_connection and ldap_connection.bound:
            ldap_connection.unbind()
            self.log.debug(f"[+] LDAP соединение закрыто")
        else:
            self.log.warning(f"{YELLOW}[!]{RESET} Нет активного LDAP соединения для закрытия")

    def search(self, ldap_connection: ldap3.Connection, ldap_filter: str, attributes: Iterable[str]) -> List[Dict]:
        """Search LDAP and return entries as dicts."""
        try:
            ldap_connection.search(
                search_base=self.base_dn,
                search_filter=ldap_filter,
                attributes=list(attributes)
            )
            results = []
            for entry in ldap_connection.entries:
                results.append(entry.entry_attributes_as_dict)
            return results
        except LDAPException as e:
            self.log.error(f"{RED}[-]{RESET} LDAP search error: {e}")
            return []

    def get_default_password_policy(self, ldap_connection: ldap3.Connection) -> dict:
        """Get default domain password policy."""
        attrs = [
            "minPwdLength", "maxPwdAge", "minPwdAge",
            "pwdHistoryLength", "pwdProperties",
            "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow",
        ]
        ldap_connection.search(
            search_base=self.base_dn,
            search_filter="(objectClass=domain)",
            attributes=attrs,
            search_scope=ldap3.BASE
        )
        if not ldap_connection.entries:
            self.log.error(f"{RED}[-]{RESET} Domain object not found")
            return {}
        e = ldap_connection.entries[0]
        def filetime_to_timedelta(value):
            # Исправлено: если значение уже timedelta, возвращаем
            if isinstance(value, timedelta):
                return value
            # Иначе конвертируем из FILETIME в timedelta
            return timedelta(seconds=abs(int(value)) // 10_000_000)
        return {
                        "minPwdLength": int(e.minPwdLength.value),
            "maxPwdAge_days": filetime_to_timedelta(e.maxPwdAge.value) // 86400,
            "minPwdAge_hours": filetime_to_timedelta(e.minPwdAge.value) // 3600,
            "pwdHistoryLength": int(e.pwdHistoryLength.value),
            "pwdProperties": int(e.pwdProperties.value),
            "lockoutThreshold": int(e.lockoutThreshold.value),
            "lockoutDuration_minutes": filetime_to_timedelta(e.lockoutDuration.value) // 60,
            "lockOutObservationWindow_minutes": filetime_to_timedelta(e.lockOutObservationWindow.value) // 60,
        }
