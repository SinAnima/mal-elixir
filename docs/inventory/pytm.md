# pytm inventory

Pin: OWASP/pytm `v1.4.1` at `5c0ecddb0c17686f9efc8dd1fa4211e4461fe2fe`. License: MIT, with the CAPEC grant and disclaimer copied in `LICENSE`. The catalog is not imported. `master` at `35a9f9f6` is not the pin.

## Catalog

`pytm/threatlib/threats.json` has 114 objects with a `SID`. Fields present on the first entries, and used by the loader, are `SID`, `target`, `description`, `details`, `Likelihood Of Attack`, `severity`, `condition`, `prerequisites`, `mitigations`, `example`, and `references`. Targets seen in the opening entries include `Lambda`, `Process`, `Server`, and `Dataflow`. The README lists the element classes: `TM`, `Element`, `Server`, `ExternalEntity`, `Datastore`, `Actor`, `Process`, `Dataflow`, `Boundary`, `Lambda`, `LLM`, and `Agent`.

Class locations:

- `pytm/actor.py`: `Actor`
- `pytm/asset.py`: `Server`, `ExternalEntity`, `Lambda`, `LLM`, `Agent`
- `pytm/process.py`: `Process`
- `pytm/datastore.py`: `Datastore`
- `pytm/dataflow.py`: `Dataflow`
- `pytm/boundary.py`: `Boundary`
- `pytm/element.py`: `Element`
- `pytm/data.py`: data carried by flows

`pytm/finding.py` stores a finding separately from the element. Findings carry the threat id, target, severity, condition text, and response or exclusion data. That split is the one a later stage has to preserve: a finding is not an attack step.

## Conditions

Conditions are Python expressions compiled by `pytm/threat.py` `_ConditionValidator`. Allowed syntax includes boolean `and` / `or` / `not`, comparisons, `is` / `in`, arithmetic, lists, tuples, sets, dicts, subscripts, slices, conditionals, and list or generator expressions. Calls are limited to `any`, `all`, `len`, `min`, `max`, and `sum`. Method calls are limited to `oneOf`, `crosses`, `enters`, `exits`, `inside`, `checkTLSVersion`, and `hasDataLeaks`. Keyword arguments, dunder attributes, and other names are rejected. The validator then `compile`s and `eval`s the expression. A later Elixir translation must not call `Code.eval_string` on these strings.

Sample conditions from the catalog:

- `target.usesEnvironmentVariables is True and target.controls.sanitizesInput is False and target.controls.checksInputBounds is False` (`INP01`)
- `target.controls.sanitizesInput is False or target.controls.encodesOutput is False` (`INP03`)
- `(target.protocol == 'HTTP' or target.usesVPN is False) and target.usesSessionTokens is True` (`CR01`)

Controls are attributes under `target.controls`, not a separate rule language. Assumptions and overrides are element properties. The Server `--describe` text in the README says assumptions can exclude threats by SID, and overrides can change a response or score.

## CLI and tests

`tm.py` is the example model. Arguments in the v1.4.1 README:

- `--dfd`, `--seq`, `--report`
- `--exclude`
- `--list`, `--list-elements`, `--describe`
- `--json`
- `--levels`
- `--colormap`
- `--stale_days`
- `--debug`

Diagram output is Graphviz DOT and PlantUML. Those renderers are upstream behavior. This project does not take them as dependencies.

Tests next to the pin:

- `tests/test_pytmfunc.py`
- `tests/test_flows_helpers.py`
- `tests/test_boundary_cycles.py`
- `tests/test_report_encoding.py`
- `tests/test_report_util.py`
- `tests/test_stale_paths.py`
- `tests/test_pydantic_models.py`
- `tests/test_private_func.py`

None of these tests were executed. Python 3.11 or newer, Graphviz, and Java are pytm's own requirements and are not requirements of the Mix package.
