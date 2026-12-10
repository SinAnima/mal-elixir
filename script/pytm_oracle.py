#!/usr/bin/env python3
"""Build the Stage 03 oracle from pytm v1.4.1. Not used by mix test."""

import copy
import importlib.util
import json
import os
import sys
import types

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "upstream", "pytm"))
sys.path.insert(0, ROOT)

pytest = types.ModuleType("pytest")


class _Raises:
    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return exc_type is not None


class _Mark:
    def parametrize(self, *_args, **_kwargs):
        return lambda function: function

    def __getattr__(self, _name):
        return lambda *_args, **_kwargs: (lambda function: function)


pytest.raises = lambda *_args, **_kwargs: _Raises()
pytest.mark = _Mark()
pytest.fixture = lambda *_args, **_kwargs: (lambda function: function)
sys.modules["pytest"] = pytest

from pytm import TM, Threat
from pytm.base import DataSet
from pytm.data import Data
from pytm.dataflow import Dataflow
from pytm.element import Element
from pytm.enums import Classification, Lifetime
from pytm.json import loads

SKIP = {
    "name",
    "controls",
    "inBoundary",
    "findings",
    "inputs",
    "outputs",
    "overrides",
    "data",
    "source",
    "sink",
    "response",
    "responseTo",
    "carriedBy",
    "processedBy",
    "traverses",
    "uuid",
}


def scalar(value):
    if isinstance(value, bool) or value is None or isinstance(value, (int, float, str)):
        return value
    if isinstance(value, Classification) or hasattr(value, "name") and value.__class__.__module__.endswith("enums"):
        return value.name
    if isinstance(value, (set, list, tuple)):
        return [scalar(item) for item in value]
    return None


def changed_controls(obj):
    controls = getattr(obj, "controls", None)
    if controls is None:
        return {}
    exported = {}
    for name, field in controls.__class__.model_fields.items():
        value = getattr(controls, name)
        default = field.default
        if value != default:
            exported[name] = scalar(value)
    return exported


def assumptions(obj):
    exported = []
    for assumption in getattr(obj, "assumptions", []) or []:
        if isinstance(assumption, str):
            exported.append(assumption)
        else:
            exported.append(
                {
                    "name": assumption.name,
                    "exclude": list(getattr(assumption, "exclude", []) or []),
                }
            )
    return exported


def data_names(value):
    if value is None:
        return []
    if isinstance(value, Data):
        return [label(value)]
    try:
        return [label(item) for item in value]
    except TypeError:
        return []


def export_fields(obj):
    exported = {}
    names = set(getattr(obj, "model_fields_set", set()))
    extra = getattr(obj, "model_extra", None) or {}
    names.update(extra)
    for name in names:
        if name in SKIP or name.startswith("_"):
            continue
        value = getattr(obj, name, extra.get(name))
        if isinstance(value, (Element, Data, Dataflow, DataSet)):
            continue
        converted = scalar(value)
        if converted is None and value is not None:
            continue
        exported[name] = converted
    return exported


def export_element(obj):
    exported = {"__class__": type(obj).__name__, "name": label(obj)}
    boundary = getattr(obj, "inBoundary", None)
    if boundary is not None:
        exported["inBoundary"] = label(boundary)
    controls = changed_controls(obj)
    if controls:
        exported["controls"] = controls
    exported.update(export_fields(obj))
    names = data_names(getattr(obj, "data", None))
    if names:
        exported["data"] = names
    items = assumptions(obj)
    if items:
        exported["assumptions"] = items
    response_to = getattr(obj, "responseTo", None)
    if response_to is not None:
        exported["responseTo"] = label(response_to)
    response = getattr(obj, "response", None)
    if response is not None:
        exported["response"] = label(response)
    if isinstance(obj, Dataflow):
        exported["source"] = label(obj.source)
        exported["sink"] = label(obj.sink)
        exported.pop("__class__", None)
    return exported


def export_data(obj):
    exported = {"name": label(obj)}
    exported.update(export_fields(obj))
    if "classification" in exported and exported["classification"] == "UNKNOWN":
        exported.pop("classification")
    return exported


def export_model(tm):
    boundaries = []
    elements = []
    flows = []
    for obj in TM._elements:
        if type(obj).__name__ == "Boundary":
            item = export_element(obj)
            item.pop("__class__", None)
            boundaries.append(item)
        elif isinstance(obj, Dataflow):
            flows.append(export_element(obj))
        else:
            elements.append(export_element(obj))
    model = {
        "name": tm.name,
        "description": tm.description or "",
        "isOrdered": bool(tm.isOrdered),
        "onDuplicates": scalar(tm.onDuplicates),
        "mergeResponses": bool(tm.mergeResponses),
        "ignoreUnused": bool(tm.ignoreUnused),
        "boundaries": boundaries,
        "data": [export_data(item) for item in TM._data],
        "elements": elements,
        "flows": flows,
    }
    items = assumptions(tm)
    if items:
        model["assumptions"] = items
    return model


def assign_ids(model):
    ids = {}
    cursor = 1
    for bucket, kind in (
        ("boundaries", "Boundary"),
        ("data", "Data"),
        ("elements", None),
        ("flows", "Dataflow"),
    ):
        for item in model[bucket]:
            item_kind = kind or item.get("__class__", "Asset")
            ids[(item_kind, item["name"])] = cursor
            cursor += 1
    return ids


def evaluate(model):
    TM.reset()
    tm = loads(json.dumps(model))
    tm.check()
    tm.resolve()
    ids = assign_ids(model)
    excluded = {(f.threat_id, f.target) for f in tm.excluded_findings}
    results = []
    for finding in list(tm.findings) + list(tm.excluded_findings):
        kind = type(next(e for e in TM._elements if e.name == finding.target)).__name__
        # Prefer the element that owns this finding object.
        owner = next(
            (
                element
                for element in TM._elements
                if finding in getattr(element, "findings", [])
                or any(getattr(item, "id", None) == finding.id and getattr(item, "threat_id", None) == finding.threat_id for item in getattr(element, "findings", []))
            ),
            None,
        )
        if owner is None:
            owner = next(element for element in TM._elements if element.name == finding.target)
        kind = type(owner).__name__
        status = "excluded" if (finding.threat_id, finding.target) in excluded else "open"
        overrides = {getattr(item, "threat_id", None) for item in getattr(owner, "overrides", []) or []}
        if status == "open" and finding.threat_id in overrides:
            status = "overridden"
        results.append(
            {
                "sid": finding.threat_id,
                "id": ids[(kind, owner.name)],
                "name": owner.name,
                "kind": kind,
                "severity": finding.severity,
                "status": status,
            }
        )
    results.sort(key=lambda item: (item["id"], item["sid"], item["status"]))
    return results


def flip(model, names):
    flipped = copy.deepcopy(model)
    for bucket in ("elements", "flows"):
        for item in flipped[bucket]:
            if item["name"] not in names:
                continue
            controls = item.setdefault("controls", {})
            for key, value in list(controls.items()):
                if isinstance(value, bool):
                    controls[key] = not value
            for key, value in list(item.items()):
                if isinstance(value, bool) and key not in {"isOrdered"}:
                    item[key] = not value
    return flipped


def scope_out(model, names):
    scoped = copy.deepcopy(model)
    for bucket in ("elements", "flows", "boundaries"):
        for item in scoped[bucket]:
            if item["name"] in names:
                item["inScope"] = False
    return scoped


def for_sid(results, sid):
    return [item for item in results if item["sid"] == sid]


NAMES = {}


def build_names():
    global NAMES
    seen = {}
    NAMES = {}
    for obj in list(TM._elements) + list(TM._data):
        base = obj.name or "item"
        seen[base] = seen.get(base, 0) + 1
        NAMES[id(obj)] = base if seen[base] == 1 else f"{base} #{seen[base]}"


def label(obj):
    if obj is None:
        return None
    return NAMES.get(id(obj), getattr(obj, "name", None))


def preserve_protocol(model):
    elements = {item["name"]: item for item in model["elements"]}
    for flow in model["flows"]:
        protocol = flow.get("protocol")
        if not protocol:
            continue
        endpoint = flow["source"] if flow.get("isResponse") or flow.get("responseTo") else flow["sink"]
        target = elements.get(endpoint)
        if target is not None:
            target["protocol"] = protocol
    return model


def main():
    spec = importlib.util.spec_from_file_location(
        "pytm_tests", os.path.join(ROOT, "tests", "test_pytmfunc.py")
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    suite = module.Testpytm()
    original = Threat.apply
    cases = []
    failures = []

    for name in dir(suite):
        if not name.startswith("test_"):
            continue
        method = getattr(suite, name)
        recorded = []

        def wrapped(self, target, _recorded=recorded):
            result = original(self, target)
            _recorded.append((self.id, id(target), bool(result)))
            return result

        TM.reset()
        tm = TM(name)
        Threat.apply = wrapped
        try:
            method()
            build_names()
        except Exception as exc:
            failures.append({"test": name, "error": f"{type(exc).__name__}: {exc}"})
            Threat.apply = original
            continue
        finally:
            Threat.apply = original
        if not recorded:
            continue
        sid = recorded[0][0]
        names = NAMES
        positive_names = {names[item[1]] for item in recorded if item[2] and item[1] in names}
        try:
            model = preserve_protocol(export_model(tm))
            accepted = for_sid(evaluate(model), sid)
        except Exception as exc:
            failures.append({"test": name, "sid": sid, "error": f"{type(exc).__name__}: {exc}"})
            continue
        reject_names = positive_names or {names[item[1]] for item in recorded if item[1] in names}
        reject_model = flip(model, reject_names)
        try:
            rejected = for_sid(evaluate(reject_model), sid)
        except Exception:
            reject_model = scope_out(model, reject_names)
            rejected = for_sid(evaluate(reject_model), sid)
        if rejected:
            matched = {item["name"] for item in accepted} | {item["name"] for item in rejected}
            reject_model = scope_out(model, matched)
            rejected = for_sid(evaluate(reject_model), sid)
        cases.append(
            {
                "sid": sid,
                "test": name,
                "accept": {"model": model, "results": accepted},
                "reject": {"model": reject_model, "results": rejected},
                "accepted": bool(accepted),
            }
        )

    TM.reset()
    os.chdir("/tmp")
    spec = importlib.util.spec_from_file_location("sample_tm", os.path.join(ROOT, "tm.py"))
    sample = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sample)
    build_names()
    system_model = export_model(sample.tm)
    system_results = evaluate(system_model)

    grouped = {}
    for case in cases:
        current = grouped.setdefault(
            case["sid"],
            {"sid": case["sid"], "test": case["test"], "accept": None, "reject": None},
        )
        if case["accepted"] and current["accept"] is None:
            current["test"] = case["test"]
            current["accept"] = case["accept"]
            current["reject"] = case["reject"]
        elif not case["accepted"] and not case["reject"]["results"]:
            current["reject"] = case["accept"]

    payload = {
        "system": {"model": system_model, "results": system_results},
        "rules": [grouped[sid] for sid in sorted(grouped)],
        "failures": failures,
        "missing_accept": [sid for sid, case in grouped.items() if not case["accept"]],
        "missing_reject": [sid for sid, case in grouped.items() if not case["reject"]],
    }
    destination = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "test", "fixtures", "upstream", "pytm", "oracle.json"))
    with open(destination, "w", encoding="utf8") as handle:
        json.dump(payload, handle, indent=2, sort_keys=True)
        handle.write("\n")
    print(
        f"rules {len(payload['rules'])} missing_accept {payload['missing_accept']} "
        f"missing_reject {payload['missing_reject']}"
    )
    print(f"failures {len(failures)}")
    for failure in failures[:20]:
        print(failure)
    print(f"system findings {len(system_results)}")


if __name__ == "__main__":
    main()
