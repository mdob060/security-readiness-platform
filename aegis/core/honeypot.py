"""Deception / honeypot engine (active defence).

AEGIS exposes a set of decoy paths that a legitimate client of a protected
application would never request, but that automated attackers and vulnerability
scanners probe almost immediately - exposed secrets, admin panels, version-control
directories, backup files and well-known web-shell locations. Any request for one
of these decoys is, by construction, hostile: there is no false-positive mode in
which a real user asks for ``/.git/config`` or ``/.env`` on a protected app.

When a decoy is touched the gateway treats the source as confirmed-malicious and
(the node layer) installs a cluster-wide block and opens an incident. This module
only decides *whether* a path is a decoy and *why*; it takes no action itself, so
it is pure and trivially testable.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# Classic attacker / scanner probes. Matched case-insensitively; an entry ending
# in "/" matches the directory and anything beneath it, otherwise it is an exact
# path match. These are deliberately paths no real client of a protected web app
# would ever request.
DEFAULT_DECOYS = (
    "/.env", "/.env.local", "/.env.backup",
    "/.git/", "/.git/config", "/.git/head",
    "/.svn/", "/.hg/",
    "/.aws/credentials", "/.ssh/id_rsa", "/.ssh/", "/id_rsa",
    "/wp-login.php", "/wp-admin/", "/wp-config.php", "/xmlrpc.php", "/wp-content/debug.log",
    "/phpmyadmin/", "/pma/", "/adminer.php", "/dbadmin/",
    "/administrator/", "/admin.php", "/admin/config.php",
    "/config.php.bak", "/config.json", "/configuration.php",
    "/server-status", "/server-info",
    "/actuator/env", "/actuator/health", "/.well-known/security.txt.bak",
    "/vendor/phpunit/phpunit/src/util/php/eval-stdin.php",
    "/shell.php", "/cmd.php", "/c99.php", "/r57.php", "/webshell.php",
    "/cgi-bin/", "/boaform/admin/formlogin",
    "/backup.sql", "/backup.zip", "/db.sql", "/dump.sql", "/database.sql",
    "/.docker/config.json", "/docker-compose.yml.bak",
    "/solr/admin/", "/telescope/requests", "/_ignition/execute-solution",
    "/api/.env", "/static/.env", "/public/.env",
)

# MITRE ATT&CK: T1595 Active Scanning (reconnaissance of the target surface).
MITRE_TECHNIQUE = "T1595"


def _norm(path: str) -> str:
    p = (path or "/").split("?", 1)[0].split("#", 1)[0].lower()
    if not p.startswith("/"):
        p = "/" + p
    # collapse duplicate slashes but keep a single trailing slash meaning
    while "//" in p:
        p = p.replace("//", "/")
    return p


@dataclass
class Honeypot:
    enabled: bool = True
    decoys: tuple[str, ...] = DEFAULT_DECOYS
    extra: tuple[str, ...] = field(default_factory=tuple)

    def configure(self, enabled=None, extra=None) -> None:
        if enabled is not None:
            self.enabled = bool(enabled)
        if extra is not None:
            self.extra = tuple(_norm(e) for e in extra if e)

    @property
    def all_decoys(self) -> tuple[str, ...]:
        return tuple(self.decoys) + tuple(self.extra)

    def match(self, path: str) -> str | None:
        """Return the decoy that a request path hits, or None."""
        p = _norm(path)
        for d in self.all_decoys:
            if d.endswith("/"):
                if p == d.rstrip("/") or p.startswith(d):
                    return d
            elif p == d:
                return d
        return None
