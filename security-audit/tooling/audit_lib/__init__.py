"""audit_lib: the implementation behind security-audit/tooling/audit.py (Python 3.8+, standard library only).

audit.py was one 8,000-line file. It is now split by topic into the modules listed in PARTS, in the original
order, and audit.py is a thin entry point, so every command, flag, MCP tool path and installer keeps working.

How the parts fit together: they were sections of one module and call each other freely, so they still share
one namespace. load() executes each part as a real module (audit_lib.<part>, with its own file name in
tracebacks), seeded with every name the earlier parts defined; once all parts are loaded, each module sees the
final shared namespace. That is exactly the single-file semantics (code at import time only sees earlier
definitions; functions resolve names when called), and it means a part can be moved or tightened into explicit
imports later without touching the others. tooling/check-pack.py refuses a name defined in two parts.

Nothing here touches sys.path: audit.py loads this package from its own directory by file location, so
`python -I audit.py` (isolated mode) works and nothing on the import path can shadow these files.
"""

import importlib.util
import sys
from pathlib import Path

PARTS = ['core', 'detect', 'hotspots', 'coverage', 'intake', 'tools', 'db', 'trojans', 'githistory', 'scan', 'validate', 'review', 'compare', 'patch', 'render', 'learn', 'deps', 'status', 'playbook', 'probe', 'progress', 'doctor', 'cli']

namespace = {}


def _is_dunder(name: str) -> bool:
    return name.startswith("__") and name.endswith("__")


def load() -> dict:
    if namespace:
        return namespace
    here = Path(__file__).resolve().parent
    modules = []
    for part in PARTS:
        full = "%s.%s" % (__name__, part)
        spec = importlib.util.spec_from_file_location(full, str(here / (part + ".py")))
        mod = importlib.util.module_from_spec(spec)
        mod.__dict__.update(namespace)          # names the earlier parts defined (import-time view)
        sys.modules[full] = mod
        spec.loader.exec_module(mod)
        namespace.update({k: v for k, v in vars(mod).items() if not _is_dunder(k)})
        modules.append(mod)
    for mod in modules:                         # run-time view: every part sees every name
        mod.__dict__.update(namespace)
    return namespace


def share(name: str, value) -> None:
    """Rebind one shared name in every part (what assigning a global did in the single file). audit.py routes
    `audit.<name> = value` here, so tests and scripts that replace a function (e.g. a network call) still work."""
    namespace[name] = value
    for part in PARTS:
        mod = sys.modules.get("%s.%s" % (__name__, part))
        if mod is not None:
            mod.__dict__[name] = value


load()
