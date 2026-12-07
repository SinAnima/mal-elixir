# Navigator inventory

Pin: canada-ca/navigator `e79eadf540ed08b8efdf8926b44e2c49a181d505` (2026-11-24). No GitHub release. License: MIT, copyright 2024 Max Neuvians.

`maxneuvians/valentine` is retired and points at `canada-ca/valentine`. That repository is Navigator. The Elixir application inside the checkout is still named `valentine` (`upstream/navigator/valentine`).

Navigator is a downstream consumer. MAL does not depend on it, on Phoenix, or on Ecto. This file only names the interfaces a later adapter would have to map. No module from this tree is copied into `lib/`.

## Model storage

Diagrams are not MAL instance models. `Valentine.Composer.DataFlowDiagram` (`lib/valentine/composer/data_flow_diagram.ex`) stores:

- `edges` and `nodes` as maps
- `raw_image`
- `workspace_id`

Node data defaults include `data_tags`, `description`, `linked_threats`, `out_of_scope`, `parent`, `security_tags`, and `technology_tags`. Edge defaults add `label` (`"Data flow"`) and `type` (`"edge"`). A trust-boundary node is created with `"type" => "trust_boundary"`.

`Valentine.RepoAnalysis.Persister` maps imported component kinds: `external_entity` becomes `actor`, `data_store` becomes `datastore`, and a missing kind becomes `process`. Lane helpers mention `actor`, `process`, and `datastore`. Those names overlap pytm classes and are not MAL assets.

## Threats, assumptions, controls, evidence

`Valentine.Composer.Threat` is an Ecto schema on `threats`. Fields include `status` (`identified`, `resolved`, `not_useful`), `priority`, a `stride` array, `mitre_tactic`, `kill_chain_phase`, `threat_level`, narrative fields (`threat_source`, `prerequisites`, `threat_action`, `threat_impact`), `impacted_goal`, `impacted_assets`, and `tags`. Threats belong to a workspace and link to assumptions, mitigations, and evidence through join schemas.

`Valentine.Composer.Assumption` stores `content`, `comments`, `status` (`confirmed` or `unconfirmed`), and `tags`, scoped to a workspace.

Related schemas in the same directory: `Mitigation`, `Control`, `Evidence`, `AssumptionThreat`, `MitigationThreat`, `EvidenceThreat`, `EvidenceAssumption`, `EvidenceMitigation`, `ReferencePackItem`, `Workspace`.

Join tables and workspace ownership are the adapter boundary. An analysis result has to be reconciled with rows a person edited. Stage 00 does not define that reconciliation.

## Tests that describe the interfaces

Under `valentine/test/valentine/composer/`:

- `threat_test.exs`
- `assumption` coverage is through the LiveView and composer tests adjacent to that directory
- `data_flow` component tests under `valentine/test/valentine_web/live/workspace/data_flow/`

None of those tests were run. The repository also contains LLM prompt modules and an MCP tool module. Those are out of scope for MAL and are not interfaces this library will call.
