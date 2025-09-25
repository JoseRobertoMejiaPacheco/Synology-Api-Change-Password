#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import requests
import json
from urllib.parse import urlparse

class SynologyPasswordChanger:
    def __init__(self, base_url, username, password, verify_tls=False, use_token=False, debug=False):
        self.base_url = self._normalize_base(base_url)
        self.session = requests.Session()
        self.username = username
        self.password = password
        self.verify = verify_tls
        self.use_token = use_token
        self.debug = debug
        self.sid = None
        self.synotoken = None

    #  utilidades internas 
    def _normalize_base(self, s: str) -> str:
        if not urlparse(s).scheme:
            s = "http://" + s
        p = urlparse(s)
        if not p.netloc:
            raise ValueError(f"base_url inválido: {s!r}")
        # Devolvemos solo esquema + host:puerto (sin path)
        return f"{p.scheme}://{p.netloc}"

    def _auth_url(self) -> str:
        return f"{self.base_url}/webapi/auth.cgi"

    def _entry_url(self) -> str:
        return f"{self.base_url}/webapi/entry.cgi"

    def _log(self, *args):
        if self.debug:
            print("[DEBUG]", *args)

    #  autenticación 
    def login(self) -> bool:
        """Inicia sesión y fija cookie 'id=<sid>' con dominio correcto (sin el AttributeError)."""
        params = {
            "api": "SYNO.API.Auth",
            "version": 7,
            "method": "login",
            "account": self.username,
            "passwd": self.password,
            "session": "Core",
            "format": "sid",
        }
        if self.use_token:
            params["enable_syno_token"] = "yes"

        self._log("LOGIN GET", self._auth_url(), {**params, "passwd": "***"})
        r = self.session.get(self._auth_url(), params=params, verify=self.verify, timeout=15)
        r.raise_for_status()
        try:
            data = r.json()
        except Exception:
            print("Error en login: respuesta no JSON:", r.text)
            return False

        self._log("LOGIN RESP", {**data, "data": {"sid": "***"} if data.get("data") else None})
        if not data.get("success"):
            print("Error en login:", data)
            return False

        self.sid = data["data"]["sid"]

        parsed = urlparse(self.base_url)
        host = parsed.hostname  # SIN puerto (p. ej. '192.168.1.135')
        try:
            if host:
                # path raíz; secure si usas https (opcional)
                self.session.cookies.set("id", self.sid, domain=host, path="/")
            else:
                # fallback sin dominio
                self.session.cookies.set("id", self.sid)
        except Exception as e:
            # No es crítico: igual enviaremos _sid en cada request
            self._log("Aviso: no se fijó cookie 'id'. Se usará _sid. Motivo:", repr(e))

        self.synotoken = data["data"].get("synotoken")
        if self.use_token and self.synotoken and self.synotoken != "--------":
            self.session.headers["X-SYNO-TOKEN"] = self.synotoken
            self._log("X-SYNO-TOKEN aplicado")

        print("Login exitoso")
        return True

    def logout(self):
        """Cerrar sesión (opcional)."""
        if not self.sid:
            return
        params = {
            "api": "SYNO.API.Auth",
            "version": 7,
            "method": "logout",
            "session": "Core",
        }
        try:
            self.session.get(self._auth_url(), params=params, verify=self.verify, timeout=10)
        finally:
            print("Sesión cerrada")

    #  utilidades de usuario 
    def list_users(self):
        """Obtiene lista de usuarios (para validaciones/mapeos)."""
        if not self.sid:
            raise RuntimeError("Debe iniciar sesión primero.")
        params = {
            "api": "SYNO.Core.User",
            "version": 1,
            "method": "list",
            "additional": '["email","description","display_name"]',
            "_sid": self.sid,
        }
        self._log("LIST GET", self._entry_url(), params)
        r = self.session.get(self._entry_url(), params=params, verify=self.verify, timeout=15)
        r.raise_for_status()
        j = r.json()
        self._log("LIST RESP", j)
        if not j.get("success"):
            raise RuntimeError(f"User list failed: {j}")
        return j["data"]["users"]

    def _resolve_name(self, identifier: str) -> str:
        """
        Si 'identifier' ya es 'name' exacto, lo devuelve.
        Si parece nombre completo o email, intenta mapearlo a 'name' real usando list_users().
        """
        if not identifier:
            return ""
        # ¿parece ya un 'name'? Damos oportunidad directa
        try:
            users = self.list_users()
        except Exception as e:
            self._log("No se pudo listar usuarios para resolver 'name':", repr(e))
            return identifier

        names = {u["name"]: u for u in users}
        if identifier in names:
            return identifier

        # case-insensitive
        lowmap = {u["name"].lower(): u["name"] for u in users}
        if identifier.lower() in lowmap:
            return lowmap[identifier.lower()]

        q = identifier.strip().lower()
        # Buscar por display_name/description/email (match exacto)
        for u in users:
            for k in ("display_name", "description", "email"):
                v = (u.get(k) or "").strip().lower()
                if v and v == q:
                    return u["name"]
        # Como último recurso, subcadena
        for u in users:
            for k in ("display_name", "description", "email"):
                v = (u.get(k) or "").strip().lower()
                if v and q in v:
                    return u["name"]

        return identifier  # devolvemos lo recibido si no hubo match

    #  cambio de contraseña 
    def change_password(self, target_user, new_password, try_resolve=True) -> bool:
        """
        Cambia contraseña en texto plano (name + passwd). Reintenta con variantes:
        - method=set   + passwd
        - method=set   + password
        - method=update+ password
        """
        if not self.sid:
            print("Primero debe iniciar sesión")
            return False

        name = target_user
        if try_resolve:
            name = self._resolve_name(target_user)

        trials = [
            {"api": "SYNO.Core.User", "version": 1, "method": "set",    "name": name, "passwd":   new_password, "_sid": self.sid},
            {"api": "SYNO.Core.User", "version": 1, "method": "set",    "name": name, "password": new_password, "_sid": self.sid},
            {"api": "SYNO.Core.User", "version": 1, "method": "update", "name": name, "password": new_password, "_sid": self.sid},
        ]

        last = None
        for data in trials:
            log_data = dict(data)
            if "passwd" in log_data:   log_data["passwd"] = "***"
            if "password" in log_data: log_data["password"] = "***"
            self._log("SET POST", self._entry_url(), log_data)

            r = self.session.post(self._entry_url(), data=data, verify=self.verify, timeout=15)
            r.raise_for_status()
            j = r.json()
            self._log("SET RESP", j)

            if j.get("success"):
                print(f"Contraseña cambiada para '{name}'")
                return True

            last = j
            # 101 = parámetros inválidos → probamos siguiente variante
            if j.get("error", {}).get("code") != 101:
                break

        print("Error al cambiar la contraseña:", json.dumps(last, ensure_ascii=False))
        return False


#  ejemplo de uso 
def main():
    # Ajusta a tu entorno:
    SYNO_URL       = "http://192.168.1.135:5000"  # o "https://192.168.1.135:5001"
    ADMIN_USER     = "admin_user"
    ADMIN_PASSWORD = "password$"

    TARGET_USER    = "Karen Zavala"   # puede ser 'name', nombre completo o email
    NEW_PASSWORD   = "NuevaP4ss!"     # asegúrate de cumplir la política de contraseñas

    syno = SynologyPasswordChanger(
        SYNO_URL,
        ADMIN_USER,
        ADMIN_PASSWORD,
        verify_tls=False,   # pon True si usas HTTPS
        use_token=False,    # True si tu NAS exige X-SYNO-TOKEN
        debug=True          # True para ver trazas
    )

    try:
        if syno.login():
            if syno.change_password(TARGET_USER, NEW_PASSWORD, try_resolve=True):
                print("Contraseña cambiada exitosamente")
            else:
                print("Error al cambiar la contraseña")
            syno.logout()
    except Exception as e:
        print(f"Error: {e}")
        raise

if __name__ == "__main__":
    main()
