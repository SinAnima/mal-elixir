# Threat models

A threat model describes a system the way [OWASP pytm](https://github.com/OWASP/pytm) does. pytm is MIT licensed. The catalog text includes CAPEC material, and that grant is kept in `NOTICE`. This page follows pytm's `tm.py` example: an actor on the internet, a web server, a SQL database behind a second boundary, and the request, insert, select, and response flows. `MAL.Threat.evaluate/2` tests that architecture against the pytm v1.4.1 catalog. A finding names a threat id and an element. It is not an attack step, and `MAL.AttackGraph` is not involved.

The catalog is OWASP pytm `v1.4.1`. This is not a simulation and it does not sample time-to-compromise.

## The tm.py system

`prepare/1` sorts flows, links responses, and fills the defaults pytm fills before findings are judged. A request flow takes its protocol, destination port, and `isEncrypted` control from the sink. Passing `protocol:` on the flow does not survive preparation. A response flow takes its protocol, source port, and `isEncrypted` control from the source.

```elixir
model =
  MAL.ThreatModel.new(name: "my test tm", description: "aaa", is_ordered: true, on_duplicates: :ignore)
  |> MAL.ThreatModel.boundary("Internet")
  |> MAL.ThreatModel.boundary("Server/DB")
  |> MAL.ThreatModel.actor("User", in_boundary: "Internet")
  |> MAL.ThreatModel.server("Web Server")
  |> MAL.ThreatModel.datastore("SQL Database", in_boundary: "Server/DB")
  |> MAL.ThreatModel.data("Password", classification: "SECRET", lifetime: "LONG")
  |> MAL.ThreatModel.flow("Request", "User", "Web Server", data: ["Password"], note: "bbb")
  |> MAL.ThreatModel.flow("Insert", "Web Server", "SQL Database", note: "ccc")
  |> MAL.ThreatModel.flow("Select", "SQL Database", "Web Server")
  |> MAL.ThreatModel.flow("Response", "Web Server", "User")

{:ok, dfd} = MAL.ThreatModel.to_dfd_mermaid(model)
{:ok, sequence} = MAL.ThreatModel.to_sequence_mermaid(model)
{:ok, analysis} = MAL.Threat.evaluate(model)
report = MAL.Threat.report(analysis)
web = Enum.find(analysis.findings, &(&1.threat_id == "AA01" and &1.target == "Web Server"))

{String.starts_with?(dfd, "flowchart LR"), String.starts_with?(sequence, "sequenceDiagram"),
 web.severity, String.contains?(report, "my test tm"), String.contains?(report, "| Request |")}
```

The data-flow diagram is a `flowchart LR`. The sequence diagram is a `sequenceDiagram`. `AA01` is one of the findings on `Web Server`, at severity `Medium`. The report's dataflow table includes a `| Request |` row on the line after the separator.

```mermaid
flowchart LR
  subgraph b1["Internet"]
    n3["User"]
  end
  n4["Web Server"]
  subgraph b2["Server/DB"]
    n5["SQL Database"]
  end
  n3 -->|Request| n4
  n4 -->|Insert| n5
  n5 -->|Select| n4
  n4 -->|Response| n3
```

`mix mal.threat.dfd`, `mix mal.threat.seq`, `mix mal.threat.report`, and `mix mal.threat.json` read the same JSON shape. `mix mal.threat.describe Server` describes a class. `mix mal.threat.rule INP03` prints one rule. None of these tasks starts Python.
