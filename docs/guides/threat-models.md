# Threat models

A threat model describes a system the way pytm does: boundaries, actors, servers, processes, datastores, flows, and the data those flows carry. `MAL.Threat.evaluate/2` tests that architecture against the pytm v1.4.1 catalog. A finding names a threat id and an element. It is not an attack step, and `MAL.AttackGraph` is not involved.

The catalog is OWASP pytm `v1.4.1`, including material from CAPEC. The text and the CAPEC grant are kept with the vendored `threats.json`. This is not a simulation and it does not sample time-to-compromise.

## A small system

`prepare/1` sorts flows, links responses, and fills the defaults pytm fills before findings are judged. A request flow takes its protocol from the sink. A response flow takes its protocol from the source.

```elixir
model =
  MAL.ThreatModel.new(name: "comments", description: "A small comment system", is_ordered: true)
  |> MAL.ThreatModel.boundary("Internet")
  |> MAL.ThreatModel.actor("User", in_boundary: "Internet")
  |> MAL.ThreatModel.server("Web",
    protocol: "HTTP",
    controls: [sanitizes_input: false, encodes_output: false]
  )
  |> MAL.ThreatModel.flow("Request", "User", "Web", protocol: "HTTP")

dfd = MAL.ThreatModel.to_dfd_mermaid(model)
sequence = MAL.ThreatModel.to_sequence_mermaid(model)
{:ok, analysis} = MAL.Threat.evaluate(model)
report = MAL.Threat.report(analysis)

{String.starts_with?(dfd, "flowchart LR"), String.starts_with?(sequence, "sequenceDiagram"),
 String.contains?(report, "comments")}
```

`mix mal.threat.dfd`, `mix mal.threat.seq`, `mix mal.threat.report`, and `mix mal.threat.json` read the same JSON shape. `mix mal.threat.describe Server` describes a class. `mix mal.threat.rule INP03` prints one rule. None of these tasks starts Python.
