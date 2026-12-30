#!/usr/bin/env python3
"""libxml2 oracle bridge for the moxml differential harness (#925).

Speaks one JSON request per line on stdin and writes one JSON response
per line on stdout. Byte payloads cross the boundary as lowercase hex.

lxml (libxml2 bindings) supplies libxml2's structured parse error
domain/type codes, recover-mode trees, C14N 1.0 / exclusive C14N bytes
and XPath 1.0 evaluation. lxml exposes no C14N 1.1 entry point, so that
mode shells out to `xmllint --c14n11` (libxml2-utils) with the input on
stdin.

Protocol (see differential/src/oracle.rs):
  {"op":"version"}
  {"op":"parse","data":HEX}
  {"op":"recover","data":HEX}
  {"op":"c14n","data":HEX,"mode":"inclusive10|inclusive11|exclusive10",
   "with_comments":BOOL}
  {"op":"xpath","data":HEX,"expr":STR,"namespaces":{PREFIX:URI}}
"""

import json
import math
import subprocess
import sys
from io import BytesIO

try:
    import lxml.etree as ET
except Exception as exc:  # reported to the harness as unavailable
    ET = None
    IMPORT_ERROR = str(exc)
else:
    IMPORT_ERROR = None


def reply(obj):
    sys.stdout.write(
        json.dumps(obj, ensure_ascii=False, separators=(",", ":")) + "\n"
    )
    sys.stdout.flush()


def ok(obj):
    obj["ok"] = True
    return obj


def fail(stage, error, errors=None):
    out = {"ok": False, "stage": stage, "error": str(error)}
    if errors:
        out["errors"] = errors
    return out


def parser(recover=False):
    return ET.XMLParser(
        no_network=True,
        resolve_entities=True,
        load_dtd=False,
        recover=recover,
        huge_tree=False,
        remove_comments=False,
        remove_pis=False,
        strip_cdata=False,
    )


def error_entries(log):
    out = []
    for entry in log:
        out.append(
            {
                "domain": int(entry.domain),
                "code": int(entry.type),
                "level": str(entry.level_name).lower(),
                "message": str(entry.message),
                "line": int(entry.line or 0),
                "column": int(entry.column or 0),
            }
        )
    return out


def parse_tree(data, recover=False):
    """Returns (tree, errors, exception_text). The tree's root is None
    when libxml2 produced no document."""
    p = parser(recover=recover)
    try:
        tree = ET.parse(BytesIO(data), p)
    except Exception as exc:
        return None, error_entries(p.error_log), str(exc)
    return tree, error_entries(p.error_log), None


def esc(text):
    return json.dumps(text, ensure_ascii=False)


def clark(tag):
    # lxml tags are already Clark notation ({uri}local or local).
    return tag


def ns_decls(el):
    """Namespace declarations introduced on this element, sorted by
    prefix (the empty string is the default namespace)."""
    parent = el.getparent()
    parent_map = parent.nsmap if parent is not None else {}
    out = []
    for prefix, uri in el.nsmap.items():
        if prefix == "xml" and uri == "http://www.w3.org/XML/1998/namespace":
            # The xml binding is implicit, not a declaration on the element.
            continue
        if parent_map.get(prefix) != uri:
            out.append((prefix or "", uri or ""))
    out.sort()
    return out


def render_node(node):
    tag = node.tag
    if isinstance(tag, str):
        attrs = ", ".join(
            "%s=%s" % (esc(k), esc(v)) for k, v in sorted(node.attrib.items())
        )
        nss = ", ".join("%s=%s" % (esc(p), esc(u)) for p, u in ns_decls(node))
        children = []
        text_run = []

        def flush_text():
            if text_run:
                children.append("T(%s)" % esc("".join(text_run)))
                text_run.clear()

        if node.text:
            text_run.append(node.text)
        for child in node:
            flush_text()
            children.append(render_node(child))
            if child.tail:
                text_run.append(child.tail)
        flush_text()
        return "E(%s;ns=[%s];attrs=[%s];children=[%s])" % (
            esc(clark(tag)),
            nss,
            attrs,
            ", ".join(children),
        )
    if tag is ET.Comment:
        return "C(%s)" % esc(node.text or "")
    if tag is ET.PI:
        return "P(%s,%s)" % (esc(node.target or ""), esc(node.text or ""))
    if tag is ET.Entity:
        return "R(%s)" % esc(node.name or "")
    return "O(%s)" % esc(str(tag))


def document_dump(tree):
    """Normalized recover-mode tree shape: document-level comments/PIs,
    the root, and element trees with sorted namespace declarations and
    attributes, adjacent text merged, CDATA merged into text, the XML
    declaration and DOCTYPE excluded."""
    root = tree.getroot()
    if root is None:
        return ""
    pre = []
    node = root.getprevious()
    while node is not None:
        pre.append(render_node(node))
        node = node.getprevious()
    pre.reverse()
    post = []
    node = root.getnext()
    while node is not None:
        post.append(render_node(node))
        node = node.getnext()
    return "".join(pre + [render_node(root)] + post)


def op_parse(req):
    data = bytes.fromhex(req["data"])
    tree, errors, _ = parse_tree(data)
    accepted = tree is not None and tree.getroot() is not None
    return ok({"accepted": accepted, "errors": errors})


def op_recover(req):
    data = bytes.fromhex(req["data"])
    tree, errors, _ = parse_tree(data, recover=True)
    dump = ""
    if tree is not None and tree.getroot() is not None:
        dump = document_dump(tree)
    return ok({"dump": dump, "errors": errors})


def c14n11(data, with_comments):
    if not with_comments:
        return fail(
            "unsupported", "xmllint --c14n11 always emits comments"
        )
    try:
        proc = subprocess.run(
            ["xmllint", "--c14n11", "--nonet", "-"],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=30,
            check=False,
        )
    except FileNotFoundError:
        return {"ok": False, "unavailable": "xmllint not found (libxml2-utils)"}
    except Exception as exc:
        return fail("c14n", exc)
    if proc.returncode != 0:
        return fail(
            "parse",
            proc.stderr.decode("utf-8", "replace").strip() or "xmllint failed",
        )
    return ok({"output": proc.stdout.hex(), "errors": []})


def op_c14n(req):
    data = bytes.fromhex(req["data"])
    mode = req.get("mode", "inclusive10")
    with_comments = bool(req.get("with_comments", False))
    if mode == "inclusive11":
        return c14n11(data, with_comments)
    tree, errors, exc = parse_tree(data)
    if tree is None or tree.getroot() is None:
        return fail("parse", exc or "parse failed", errors)
    try:
        if mode == "inclusive10":
            out = ET.tostring(tree, method="c14n", with_comments=with_comments)
        elif mode == "exclusive10":
            out = ET.tostring(
                tree, method="c14n", exclusive=True, with_comments=with_comments
            )
        else:
            return fail("internal", "unknown c14n mode " + str(mode))
    except Exception as exc:
        return fail("c14n", exc, errors)
    return ok({"output": out.hex(), "errors": errors})


def element_path(el):
    parts = []
    cur = el
    while cur is not None and isinstance(getattr(cur, "tag", None), str):
        tag = clark(cur.tag)
        index = 1
        sib = cur.getprevious()
        while sib is not None:
            if isinstance(getattr(sib, "tag", None), str) and clark(sib.tag) == tag:
                index += 1
            sib = sib.getprevious()
        parts.append("%s[%d]" % (tag, index))
        cur = cur.getparent()
    parts.reverse()
    return "/" + "/".join(parts)


def clark_attr(owner, attrname):
    if attrname.startswith("{"):
        return attrname
    if ":" in attrname:
        prefix, local = attrname.split(":", 1)
        uri = owner.nsmap.get(prefix) if owner is not None else None
        if uri:
            return "{%s}%s" % (uri, local)
    return attrname


def string_value(el):
    return "".join(el.itertext())


def normalize_node(item):
    if isinstance(item, ET._ElementUnicodeResult):
        parent = item.getparent()
        if item.is_attribute:
            base = element_path(parent) if parent is not None else "/"
            name = item.attrname or ""
            return {
                "kind": "attribute",
                "path": "%s/@%s" % (base, clark_attr(parent, name)),
                "name": clark_attr(parent, name),
                "value": str(item),
            }
        if item.is_text or item.is_tail:
            if item.is_tail and parent is not None:
                # lxml reports a tail text's parent as the element whose
                # tail it is; the text node itself sits under that
                # element's parent.
                parent = parent.getparent()
            base = element_path(parent) if parent is not None else "/"
            return {
                "kind": "text",
                "path": "%s/text()" % base,
                "name": "",
                "value": str(item),
            }
        return {"kind": "string", "path": "", "name": "", "value": str(item)}
    if isinstance(item, tuple) and len(item) == 2:
        return {
            "kind": "namespace",
            "path": "",
            "name": "" if item[0] is None else str(item[0]),
            "value": "" if item[1] is None else str(item[1]),
        }
    tag = getattr(item, "tag", None)
    if tag is ET.Comment:
        parent = item.getparent()
        base = element_path(parent) if parent is not None else "/"
        return {
            "kind": "comment",
            "path": "%s/comment()" % base,
            "name": "",
            "value": item.text or "",
        }
    if tag is ET.PI:
        parent = item.getparent()
        base = element_path(parent) if parent is not None else "/"
        target = item.target or ""
        return {
            "kind": "pi",
            "path": "%s/processing-instruction(%s)" % (base, target),
            "name": target,
            "value": item.text or "",
        }
    if isinstance(tag, str):
        return {
            "kind": "element",
            "path": element_path(item),
            "name": clark(tag),
            "value": string_value(item),
        }
    return {"kind": "other", "path": "", "name": str(tag), "value": ""}


def encode_number(value):
    value = float(value)
    if math.isnan(value):
        return "NaN"
    if math.isinf(value):
        return "Infinity" if value > 0 else "-Infinity"
    return repr(value)


def normalize_xpath(value):
    if isinstance(value, bool):
        return {"type": "boolean", "value": value}
    if isinstance(value, (int, float)):
        return {"type": "number", "value": encode_number(value)}
    if isinstance(value, list):
        return {"type": "nodeset", "nodes": [normalize_node(n) for n in value]}
    return {"type": "string", "value": str(value)}


def op_xpath(req):
    data = bytes.fromhex(req["data"])
    expr = req["expr"]
    namespaces = req.get("namespaces") or {}
    tree, errors, exc = parse_tree(data)
    if tree is None or tree.getroot() is None:
        return fail("parse", exc or "parse failed", errors)
    try:
        result = tree.xpath(expr, namespaces=namespaces)
    except Exception as exc:
        return fail("xpath", exc, errors)
    try:
        normalized = normalize_xpath(result)
    except Exception as exc:
        return fail("normalize", exc, errors)
    return ok({"result": normalized})


def op_version(_req):
    if ET is None:
        return {"ok": False, "unavailable": IMPORT_ERROR}
    lxml_version = ".".join(str(p) for p in ET.LXML_VERSION)
    libxml_version = ".".join(str(p) for p in ET.LIBXML_VERSION)
    try:
        proc = subprocess.run(
            ["xmllint", "--version"],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            timeout=10,
            check=False,
        )
        first = proc.stdout.decode("utf-8", "replace").splitlines()[0].strip()
    except Exception:
        first = "xmllint unavailable"
    return ok(
        {
            "engine": "libxml2",
            "version": "lxml %s / libxml2 %s; %s" % (lxml_version, libxml_version, first),
        }
    )


OPS = {
    "version": op_version,
    "parse": op_parse,
    "recover": op_recover,
    "c14n": op_c14n,
    "xpath": op_xpath,
}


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
        if ET is None:
            reply({"ok": False, "unavailable": IMPORT_ERROR})
            continue
        handler = OPS.get(req.get("op"))
        if handler is None:
            reply({"ok": False, "stage": "protocol", "error": "unknown op"})
            continue
        try:
            reply(handler(req))
        except Exception as exc:  # never let one input kill the bridge
            reply({"ok": False, "stage": "internal", "error": str(exc)})


if __name__ == "__main__":
    main()
