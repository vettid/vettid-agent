#!/usr/bin/env python3
"""Runs polkit's own handler logic over corpus/*.policy and writes the
actions it would load, with their defaults and exec annotations, to
expected.json.

The logic is a port of _start, _cdata and _end of polkit's
src/polkitbackend/polkitbackendactionpool.c (process_policy_file): expat
reports each text piece to the character handler on its own and a default
takes the last valid piece; an element it doesn't know there is skipped
whole; an invalid default, a bad action or annotate attribute list, or a
parse error stops the parser, and the actions completed before it stay.

    python3 polkit_logic.py        # rewrites expected.json
    python3 polkit_logic.py check  # fails if expected.json differs
    python3 polkit_logic.py dump DIR  # prints the same for the files of DIR

The Go test (policydiff_linux_test.go) reads expected.json and needs no
Python. Standard library only (pyexpat).
"""
import json
import os
import sys
from xml.parsers import expat

VALID = {"no", "auth_self", "auth_admin", "auth_self_keep", "auth_admin_keep", "yes"}

NONE, UNKNOWN, POLICY_CONFIG, VENDOR, VENDOR_URL, ICON, ACTION, DESC, MSG, AVENDOR, AVENDOR_URL, AICON, DEFAULTS, ANY, INACTIVE, ACTIVE, ANNOTATE = range(17)


class Stop(Exception):
    pass


def load(path):
    with open(path, "rb") as f:
        xml = f.read()
    # g_file_get_contents then strlen(): the text stops at a NUL
    xml = xml.split(b"\0", 1)[0]
    st = {"state": NONE, "stack": [], "actions": [], "cur": None, "key": None}
    p = expat.ParserCreate()
    p.ordered_attributes = True  # attr as [k, v, k, v ...], like the C array

    def start(el, attr):
        n = len(attr)  # entries, as the C code counts them
        s = st["state"]
        new = NONE
        if s == NONE:
            if el == "policyconfig":
                new = POLICY_CONFIG
        elif s == POLICY_CONFIG:
            if el == "action":
                if n != 2 or attr[0] != "id":
                    raise Stop()
                new = ACTION
                st["cur"] = {"id": attr[1], "any": "no", "inactive": "no", "active": "no", "annotations": {}}
            elif el == "vendor" and n == 0:
                new = VENDOR
            elif el == "vendor_url" and n == 0:
                new = VENDOR_URL
            elif el == "icon_name" and n == 0:
                new = ICON
        elif s == ACTION:
            if el == "defaults":
                new = DEFAULTS
            elif el == "description":
                new = DESC
            elif el == "message":
                new = MSG
            elif el == "vendor" and n == 0:
                new = AVENDOR
            elif el == "vendor_url" and n == 0:
                new = AVENDOR_URL
            elif el == "icon_name" and n == 0:
                new = AICON
            elif el == "annotate":
                if n != 2 or attr[0] != "key":
                    raise Stop()
                new = ANNOTATE
                st["key"] = attr[1]
        elif s == DEFAULTS:
            new = {"allow_any": ANY, "allow_inactive": INACTIVE, "allow_active": ACTIVE}.get(el, NONE)
        if new == NONE:
            new = UNKNOWN
        st["state"] = new
        st["stack"].append(new)

    def cdata(data):
        s = st["state"]
        field = {ANY: "any", INACTIVE: "inactive", ACTIVE: "active"}.get(s)
        if field:
            if data not in VALID:
                raise Stop()
            st["cur"][field] = data
        elif s == ANNOTATE:
            st["cur"]["annotations"][st["key"]] = data

    def end(el):
        if st["state"] == ACTION:
            st["actions"].append(st["cur"])
        st["stack"].pop()
        st["state"] = st["stack"][-1] if st["stack"] else NONE

    p.StartElementHandler = start
    p.CharacterDataHandler = cdata
    p.EndElementHandler = end
    try:
        p.Parse(xml, True)
    except (Stop, expat.ExpatError):
        pass
    return [
        {"id": a["id"], "any": a["any"], "inactive": a["inactive"], "active": a["active"],
         "exec_path": a["annotations"].get("org.freedesktop.policykit.exec.path", ""),
         "exec_argv1": a["annotations"].get("org.freedesktop.policykit.exec.argv1", "")}
        for a in st["actions"]
    ]


def dump(directory):
    """Prints {file: actions} for every .policy file of directory (the fuzz
    test's input); nothing is written."""
    out = {n: load(os.path.join(directory, n)) for n in sorted(os.listdir(directory)) if n.endswith(".policy")}
    print(json.dumps(out, sort_keys=True))


def main():
    if len(sys.argv) > 2 and sys.argv[1] == "dump":
        dump(sys.argv[2])
        return
    here = os.path.dirname(os.path.abspath(__file__))
    corpus = os.path.join(here, "corpus")
    out = {n: load(os.path.join(corpus, n)) for n in sorted(os.listdir(corpus)) if n.endswith(".policy")}
    text = json.dumps(out, indent=1, sort_keys=True) + "\n"
    target = os.path.join(here, "expected.json")
    if len(sys.argv) > 1 and sys.argv[1] == "check":
        if open(target).read() != text:
            sys.exit("expected.json differs")
        return
    with open(target, "w") as f:
        f.write(text)


main()
