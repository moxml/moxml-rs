#!/usr/bin/env python3
"""expat oracle bridge for the moxml differential harness (#925).

Speaks the same line-delimited JSON protocol as libxml2_oracle.py. The
oracle is Python's stdlib pyexpat (libexpat), so it needs no third-party
package. External entities are never fetched (param entity parsing is
disabled); internal entities are expanded, matching the moxml reader.
"""

import json
import sys
from xml.parsers import expat


def reply(obj):
    sys.stdout.write(
        json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"
    )
    sys.stdout.flush()


def ok(obj):
    obj["ok"] = True
    return obj


def error_name(code):
    try:
        return expat.ErrorString(code)
    except Exception:
        return "unknown"


def op_parse(req):
    data = bytes.fromhex(req["data"])
    # Namespace processing on (moxml parses namespaces): expat reports
    # unbound prefixes, duplicate expanded-name attributes and reserved
    # xmlns bindings as errors instead of silently accepting them.
    parser = expat.ParserCreate(namespace_separator=" ")
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)
    try:
        parser.Parse(data, True)
    except expat.ExpatError as exc:
        code = int(exc.code)
        return ok(
            {
                "accepted": False,
                "errors": [
                    {
                        "code": code,
                        "name": error_name(code),
                        "message": str(exc),
                        "line": int(getattr(exc, "lineno", 0) or 0),
                        "column": int(getattr(exc, "offset", 0) or 0),
                    }
                ],
            }
        )
    except Exception as exc:
        return ok(
            {
                "accepted": False,
                "errors": [
                    {
                        "code": -1,
                        "name": "internal",
                        "message": str(exc),
                        "line": 0,
                        "column": 0,
                    }
                ],
            }
        )
    return ok({"accepted": True, "errors": []})


def op_version(_req):
    return ok({"engine": "expat", "version": "pyexpat %s" % expat.EXPAT_VERSION})


OPS = {"version": op_version, "parse": op_parse}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except Exception as exc:
            reply({"ok": False, "stage": "protocol", "error": str(exc)})
            continue
        handler = OPS.get(req.get("op"))
        if handler is None:
            reply({"ok": False, "stage": "protocol", "error": "unknown op"})
            continue
        try:
            reply(handler(req))
        except Exception as exc:
            reply({"ok": False, "stage": "internal", "error": str(exc)})


if __name__ == "__main__":
    main()
