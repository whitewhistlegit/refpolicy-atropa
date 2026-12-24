#!/usr/bin/env python3
"""Regression test for gate_check.py's handling of the Type Attributes section.

A pure member addition to an attribute (sediff "* attr (N Added types)" with "+ type"
lines, or a brand-new attribute) is ADDITIVE: the rules the attribute brings are compared
in the Allow/Dontaudit sections. Anything that removes a member, or re-types one (a
removal plus an addition), stays NON-ADDITIVE, as does any other unhandled section.

Usage: test_gate_check_attrs.py [path/to/gate_check.py]   (default: ../gate_check.py)
Pure text fixtures in sediff 4.7.1 format; no sediff, no policy and no system access.
"""
import importlib.util
import os
import sys

here = os.path.dirname(os.path.abspath(__file__))
path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "..", "gate_check.py")
spec = importlib.util.spec_from_file_location("gate_check_under_test", path)
gc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gc)

ATTR_ADD = """Type Attributes (0 Added, 0 Removed, 2 Modified)

Type Attributes (0 Added, 0 Removed, 2 Modified)
   Modified Type Attributes: 2
      * fixed_disk_raw_read (1 Added types)
          + sysadm_t
      * fixed_disk_raw_write (1 Added types)
          + sysadm_t
"""
ATTR_NEW = """Type Attributes (1 Added, 0 Removed, 0 Modified)

Type Attributes (1 Added, 0 Removed, 0 Modified)
   Added Type Attributes: 1
      + foo_typeattr_1
"""
ATTR_RM = """Type Attributes (0 Added, 0 Removed, 1 Modified)

Type Attributes (0 Added, 0 Removed, 1 Modified)
   Modified Type Attributes: 1
      * fixed_disk_raw_read (1 Removed types)
          - sysadm_t
"""
ATTR_RETYPE = """Type Attributes (0 Added, 0 Removed, 1 Modified)

Type Attributes (0 Added, 0 Removed, 1 Modified)
   Modified Type Attributes: 1
      * file_type (1 Added types, 1 Removed types)
          + new_t
          - old_t
"""
ATTR_REMOVED_ATTR = """Type Attributes (0 Added, 1 Removed, 0 Modified)

Type Attributes (0 Added, 1 Removed, 0 Modified)
   Removed Type Attributes: 1
      - gone_typeattr
"""
ALLOW_ADD = """Allow Rules (3 Added, 0 Removed, 0 Modified)

Allow Rules (3 Added, 0 Removed, 0 Modified)
   Added Allow Rules: 3
      + allow a_t b_t:file read;
"""
OTHER = """Constraints (1 Added, 0 Removed, 0 Modified)

Constraints (1 Added, 0 Removed, 0 Modified)
   Added Constraints: 1
      + constrain file write ( t1 != aide_t );
"""

CONSTRAINED = {"can_change_object_identity", "ubac_constrained_type", "u1", "t1", "file", "create"}
ATTR_CCOI = ATTR_ADD.replace("fixed_disk_raw_read", "can_change_object_identity")
ATTR_UBAC = ATTR_ADD.replace("fixed_disk_raw_write", "ubac_constrained_type")
ATTR_MEMBER_NAMED = ATTR_ADD.replace("+ sysadm_t\n      * fixed_disk_raw_write", "+ ubac_constrained_type\n      * fixed_disk_raw_write")

CASES = [
    ("members added", ATTR_ADD, True),
    ("members added + allow added", ATTR_ADD + ALLOW_ADD, True),
    ("new attribute", ATTR_NEW, True),
    ("member removed", ATTR_RM, False),
    ("member re-typed (add + remove)", ATTR_RETYPE, False),
    ("attribute removed", ATTR_REMOVED_ATTR, False),
    ("members added + constraint (still unhandled)", ATTR_ADD + OTHER, False),
    ("member added to can_change_object_identity", ATTR_CCOI, False),
    ("member added to ubac_constrained_type", ATTR_UBAC, False),
    ("constrained name appears as the added member", ATTR_MEMBER_NAMED, False),
    ("constraints could not be queried (None)", ATTR_ADD, False, None),
    ("removal hidden next to an addition", ATTR_ADD + ATTR_RM.replace("Type Attributes (0 Added, 0 Removed, 1 Modified)\n\nType Attributes (0 Added, 0 Removed, 1 Modified)", "Type Attributes (0 Added, 0 Removed, 1 Modified)"), False),
]

fail = 0
for case in CASES:
    label, text, want_additive = case[:3]
    names = case[3] if len(case) > 3 else CONSTRAINED
    reasons = gc.classify(text, names)
    got = not reasons
    ok = got == want_additive
    fail |= not ok
    print("%-4s %-46s expected=%-13s got=%s" % ("PASS" if ok else "FAIL", label,
          "ADDITIVE" if want_additive else "NON-ADDITIVE", "ADDITIVE" if got else "NON-ADDITIVE"))
    if not ok:
        print("     reasons:", reasons)
sys.exit(fail)
