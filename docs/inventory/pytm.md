# pytm inventory

Pin: OWASP/pytm `v1.4.1` at `5c0ecddb0c17686f9efc8dd1fa4211e4461fe2fe`. License: MIT, with the CAPEC grant and disclaimer copied in `LICENSE`. The catalog is vendored at `test/fixtures/upstream/pytm/threats.json` and translated into `MAL.Threat.Catalog`. `master` at `35a9f9f6` is not the pin.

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

The semantic tests are ported. DOT and PlantUML bytes, `test_private_func.py`, and the Pydantic set-coercion tests are not. Python is the oracle that produced `test/fixtures/upstream/pytm/oracle.json`. It is not a requirement of the Mix package. Graphviz and Java are not used.

## Fields and defaults

Taken from the pydantic models at pytm `v1.4.1` (`5c0ecddb`). A class lists the fields it declares. Asset classes also have the Element fields, and Server, Process, Datastore, ExternalEntity, Lambda, LLM, and Agent also have the Asset fields. Omitted controls use the Controls defaults below. An unknown field or control is an error. `lifetime` on a JSON data object is stored as its own field and is not `credentialsLife`.

### Element

| Field | Default |
| --- | --- |
| `name` | `required` |
| `description` | `''` |
| `inBoundary` | `None` |
| `inScope` | `True` |
| `maxClassification` | `UNKNOWN` |
| `minTLSVersion` | `NONE` |
| `findings` | `[]` |
| `overrides` | `[]` |
| `assumptions` | `[]` |
| `levels` | `{0}` |
| `sourceFiles` | `[]` |
| `controls` | Controls defaults |
| `severity` | `0` |
| `uuid` | generated |
| `is_drawn` | `False` |

### Boundary

No fields beyond its parent.

### Actor

| Field | Default |
| --- | --- |
| `port` | `-1` |
| `protocol` | `''` |
| `data` | empty |
| `inputs` | `[]` |
| `outputs` | `[]` |
| `isAdmin` | `False` |

### Asset

| Field | Default |
| --- | --- |
| `port` | `-1` |
| `protocol` | `''` |
| `data` | empty |
| `inputs` | `[]` |
| `outputs` | `[]` |
| `onAWS` | `False` |
| `handlesResources` | `False` |
| `usesEnvironmentVariables` | `False` |
| `OS` | `''` |

### Server

| Field | Default |
| --- | --- |
| `usesSessionTokens` | `False` |
| `usesCache` | `False` |
| `usesVPN` | `False` |
| `usesXMLParser` | `False` |

### ExternalEntity

| Field | Default |
| --- | --- |
| `hasPhysicalAccess` | `False` |

### Process

| Field | Default |
| --- | --- |
| `codeType` | `'Unmanaged'` |
| `implementsCommunicationProtocol` | `False` |
| `tracksExecutionFlow` | `False` |
| `implementsAPI` | `False` |
| `environment` | `''` |
| `allowsClientSideScripting` | `False` |

### Datastore

| Field | Default |
| --- | --- |
| `onRDS` | `False` |
| `storesLogData` | `False` |
| `storesPII` | `False` |
| `storesSensitiveData` | `False` |
| `isSQL` | `True` |
| `isShared` | `False` |
| `hasWriteAccess` | `False` |
| `type` | `UNKNOWN` |

### Lambda

| Field | Default |
| --- | --- |
| `environment` | `''` |
| `implementsAPI` | `False` |

### LLM

| Field | Default |
| --- | --- |
| `isThirdParty` | `True` |
| `isSelfHosted` | `False` |
| `processesPersonalData` | `False` |
| `retainsUserData` | `False` |
| `hasAgentCapabilities` | `False` |
| `hasAccessToSensitiveSystems` | `False` |
| `executesCode` | `False` |
| `hasContentFiltering` | `False` |
| `hasSystemPrompt` | `True` |
| `processesUntrustedInput` | `True` |
| `hasRAG` | `False` |
| `hasFineTuning` | `False` |

### Agent

| Field | Default |
| --- | --- |
| `usesExternalTools` | `False` |
| `validatesToolLaunchConfig` | `False` |

### Dataflow

| Field | Default |
| --- | --- |
| `source` | `required` |
| `sink` | `required` |
| `isResponse` | `False` |
| `response` | `None` |
| `responseTo` | `None` |
| `srcPort` | `-1` |
| `dstPort` | `-1` |
| `tlsVersion` | `NONE` |
| `protocol` | `''` |
| `data` | empty |
| `order` | `-1` |
| `implementsCommunicationProtocol` | `False` |
| `note` | `''` |
| `usesVPN` | `False` |
| `usesSessionTokens` | `False` |

### Data

| Field | Default |
| --- | --- |
| `name` | `required` |
| `description` | `''` |
| `format` | `''` |
| `classification` | `UNKNOWN` |
| `isPII` | `False` |
| `isCredentials` | `False` |
| `credentialsLife` | `NONE` |
| `isStored` | `False` |
| `isDestEncryptedAtRest` | `False` |
| `isSourceEncryptedAtRest` | `False` |
| `carriedBy` | `[]` |
| `processedBy` | `[]` |

### Controls

| Field | Default |
| --- | --- |
| `authenticatesDestination` | `False` |
| `authenticatesSource` | `False` |
| `authenticationScheme` | `''` |
| `authorizesSource` | `False` |
| `checksDestinationRevocation` | `False` |
| `checksInputBounds` | `False` |
| `definesConnectionTimeout` | `False` |
| `disablesDTD` | `False` |
| `disablesiFrames` | `False` |
| `encodesHeaders` | `False` |
| `encodesOutput` | `False` |
| `encryptsCookies` | `False` |
| `encryptsSessionData` | `False` |
| `handlesCrashes` | `False` |
| `handlesInterruptions` | `False` |
| `handlesResourceConsumption` | `False` |
| `hasAccessControl` | `False` |
| `implementsAuthenticationScheme` | `False` |
| `implementsCSRFToken` | `False` |
| `implementsNonce` | `False` |
| `implementsPOLP` | `False` |
| `implementsServerSideValidation` | `False` |
| `implementsStrictHTTPValidation` | `False` |
| `invokesScriptFilters` | `False` |
| `isEncrypted` | `False` |
| `isEncryptedAtRest` | `False` |
| `isHardened` | `False` |
| `isResilient` | `False` |
| `providesConfidentiality` | `False` |
| `providesIntegrity` | `False` |
| `sanitizesInput` | `False` |
| `tracksExecutionFlow` | `False` |
| `usesCodeSigning` | `False` |
| `usesEncryptionAlgorithm` | `''` |
| `usesMFA` | `False` |
| `usesParameterizedInput` | `False` |
| `usesSecureFunctions` | `False` |
| `usesStrongSessionIdentifiers` | `False` |
| `usesVPN` | `False` |
| `validatesContentType` | `False` |
| `validatesHeaders` | `False` |
| `validatesInput` | `False` |
| `verifySessionIdentifiers` | `False` |

