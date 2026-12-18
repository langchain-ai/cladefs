# Copyright 2026 The cladefs Authors. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Bazel XML queries and transitive rule inputs."""

import subprocess
import xml.etree.ElementTree as ET


def query(root, expression):
    xml = subprocess.check_output(["bazel", "query", "--noimplicit_deps", "--output=xml",
                                   expression], cwd=root)
    return ET.fromstring(xml)


def rules(document, *, include_args=False):
    result = {}
    for rule in document.findall("rule"):
        entry = (rule.attrib["class"], {child.attrib["name"] for child in rule.findall("rule-input")})
        if include_args:
            entry += ([arg.attrib["value"] for arg in rule.findall("list[@name='args']/string")],)
        result[rule.attrib["name"]] = entry
    return result


def closure(rules, target):
    seen, todo = set(), [target]
    while todo:
        label = todo.pop()
        if label not in seen:
            seen.add(label)
            if label in rules:
                todo.extend(rules[label][1])
    return seen
