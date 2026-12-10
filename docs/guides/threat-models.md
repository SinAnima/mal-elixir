# Threat models

A threat model describes a system the way [OWASP pytm](https://github.com/OWASP/pytm) does. `MAL.Threat.evaluate/3` tests that architecture against the pytm v1.4.1 catalog. A finding names a threat id and an element. It is not an attack step, and `MAL.AttackGraph` is not involved. This is not a simulation, and it does not sample time-to-compromise.

This page builds pytm's own example, `tm.py` at v1.4.1, with the Elixir constructors. pytm is MIT licensed. The example's names, notes, and description are pytm's. The catalog text includes CAPEC material, and that grant is kept in `NOTICE`.

## The tm.py system

`tm.py` models a web-based comment system. A user on the internet posts comments to a web server in an AWS VPC. The web server stores them in a SQL database, which checks identities against a second database. A Lambda cleans the database. The web server sends comments to a self-hosted moderation LLM and drafts to a third-party writing assistant. A moderation agent reads comment history. Four flows are responses to an earlier request, set with `response_to:`. The model sets `merge_responses: true`, so the diagram draws each request and its response as one edge.

The web server's assumption excludes `INP16`, because the server does not use PHP. An excluded finding is kept in `analysis.excluded` and is not in `analysis.findings`.

```elixir
alias MAL.ThreatModel

model =
  ThreatModel.new(
    name: "my test tm",
    description: """
    This is a sample threat model of a very simple system - a web-based comment system.
    The user enters comments and these are added to a database and displayed back to the user.
    The thought is that it is, though simple, a complete enough example to express meaningful threats.
    """,
    is_ordered: true,
    merge_responses: true,
    assumptions: [
      ThreatModel.assumption("Here you can document a list of assumptions about the system")
    ]
  )
  |> ThreatModel.boundary("Internet")
  |> ThreatModel.boundary("Server/DB", levels: [2])
  |> ThreatModel.boundary("AWS VPC")
  |> ThreatModel.actor("User", in_boundary: "Internet", levels: [2])
  |> ThreatModel.server("Web Server",
    in_boundary: "AWS VPC",
    os: "Ubuntu",
    controls: [
      is_hardened: true,
      sanitizes_input: false,
      encodes_output: true,
      authorizes_source: false
    ],
    source_files: ["pytm/json.py", "docs/basic_template.md"],
    assumptions: [ThreatModel.assumption("This webserver does not use PHP", exclude: ["INP16"])]
  )
  |> ThreatModel.datastore("SQL Database",
    in_boundary: "Server/DB",
    os: "CentOS",
    controls: [is_hardened: false],
    type: "SQL",
    in_scope: true,
    max_classification: "RESTRICTED",
    levels: [2]
  )
  |> ThreatModel.datastore("Real Identity Database",
    in_boundary: "Server/DB",
    os: "CentOS",
    source_files: ["pytm/pytm.py"],
    controls: [is_hardened: true],
    type: "SQL",
    in_scope: true,
    stores_pii: true,
    max_classification: "TOP_SECRET"
  )
  |> ThreatModel.lambda("AWS Lambda",
    in_boundary: "AWS VPC",
    controls: [has_access_control: true],
    levels: [1, 2]
  )
  |> ThreatModel.llm("Comment Moderation LLM",
    in_boundary: "AWS VPC",
    is_self_hosted: true,
    processes_untrusted_input: true,
    has_content_filtering: true,
    has_system_prompt: true
  )
  |> ThreatModel.llm("AI Writing Assistant",
    in_boundary: "AWS VPC",
    is_third_party: true,
    processes_untrusted_input: true,
    processes_personal_data: true,
    has_content_filtering: false,
    has_system_prompt: true
  )
  |> ThreatModel.agent("Moderation Agent",
    in_boundary: "Server/DB",
    uses_external_tools: true,
    validates_tool_launch_config: false
  )
  |> ThreatModel.data("Token verifying user identity", classification: "SECRET")
  |> ThreatModel.data("Comments in HTML or Markdown", classification: "PUBLIC")
  |> ThreatModel.data("Insert query with comments", classification: "PUBLIC")
  |> ThreatModel.data("Web server retrieves comments from DB", classification: "PUBLIC")
  |> ThreatModel.data("Web server shows comments to the end user", classification: "PUBLIC")
  |> ThreatModel.data("Serverless function clears DB", classification: "PUBLIC")
  |> ThreatModel.data("Comment submitted for moderation", classification: "PUBLIC")
  |> ThreatModel.data("Moderation verdict", classification: "PUBLIC")
  |> ThreatModel.data("User draft text for AI assistance", classification: "PUBLIC")
  |> ThreatModel.data("AI-generated comment suggestion", classification: "PUBLIC")
  |> ThreatModel.data("User ID Token",
    description: "Some unique token that represents the user real data in the secret database",
    classification: "TOP_SECRET"
  )
  |> ThreatModel.flow(
    "Database verify real user identity",
    "SQL Database",
    "Real Identity Database",
    protocol: "RDA-TCP",
    dst_port: 40234,
    data: ["Token verifying user identity"],
    note: "Verifying that the user is who they say they are.",
    max_classification: "SECRET"
  )
  |> ThreatModel.flow("User enters comments (*)", "User", "Web Server",
    protocol: "HTTP",
    dst_port: 80,
    data: ["Comments in HTML or Markdown"],
    note: "This is a simple web app\nthat stores and retrieves user comments."
  )
  |> ThreatModel.flow("Insert query with comments", "Web Server", "SQL Database",
    protocol: "MySQL",
    dst_port: 3306,
    data: ["Insert query with comments"],
    note: "Web server inserts user comments\ninto it's SQL query and stores them in the DB."
  )
  |> ThreatModel.flow("Retrieve comments", "SQL Database", "Web Server",
    protocol: "MySQL",
    dst_port: 80,
    data: ["Web server retrieves comments from DB"],
    response_to: "Insert query with comments"
  )
  |> ThreatModel.flow("Show comments (*)", "Web Server", "User",
    protocol: "HTTP",
    data: ["Web server shows comments to the end user"],
    response_to: "User enters comments (*)"
  )
  |> ThreatModel.flow("Serverless function periodically cleans DB", "AWS Lambda", "SQL Database",
    protocol: "MySQL",
    dst_port: 3306,
    data: ["Serverless function clears DB"]
  )
  |> ThreatModel.flow("Send comment for moderation", "Web Server", "Comment Moderation LLM",
    protocol: "HTTPS",
    dst_port: 443,
    data: ["Comment submitted for moderation"]
  )
  |> ThreatModel.flow("Moderation verdict", "Comment Moderation LLM", "Web Server",
    protocol: "HTTPS",
    data: ["Moderation verdict"],
    response_to: "Send comment for moderation"
  )
  |> ThreatModel.flow("Request AI comment assistance", "Web Server", "AI Writing Assistant",
    protocol: "HTTPS",
    dst_port: 443,
    data: ["User draft text for AI assistance"]
  )
  |> ThreatModel.flow("Return AI suggestion", "AI Writing Assistant", "Web Server",
    protocol: "HTTPS",
    data: ["AI-generated comment suggestion"],
    response_to: "Request AI comment assistance"
  )
  |> ThreatModel.flow("Agent queries user comment history", "Moderation Agent", "SQL Database",
    protocol: "MySQL",
    dst_port: 3306
  )

{:ok, analysis} = MAL.Threat.evaluate(model)
{length(analysis.findings), Enum.map(analysis.excluded, &{&1.threat_id, &1.target})}
```

The result is `{138, [{"INP16", "Web Server"}]}`. pytm v1.4.1 reports the same 138 open findings for `tm.py`, and the same excluded one. `test/mal/threat_guide_test.exs` compares every `{threat id, element}` pair in this block with the recorded pytm result in `test/fixtures/upstream/pytm/oracle.json`.

pytm's `tm.py` also lists `traverses` and `processedBy` on the `User ID Token` data. Both are derived from the flows during preparation, so this page does not set them. That token is on no flow, and it appears only in the data dictionary.

## Findings

Each finding carries the rule's id, severity, and description. The writing assistant is a third-party LLM that processes untrusted input and personal data without content filtering:

```elixir
for finding <- analysis.findings, finding.target == "AI Writing Assistant" do
  {finding.threat_id, finding.severity, finding.description}
end
```

That returns four findings, all `High`: `LLM01` direct prompt injection, `LLM03` sensitive data leakage to a third-party provider, `LLM07` jailbreaking and safety bypass, and `LLM08` sensitive information disclosure through output. The moderation agent has one, `LLM09` untrusted tool launch configuration, because it uses external tools and does not validate their launch configuration.

## Diagrams

`MAL.ThreatModel.to_dfd_mermaid/2` and `MAL.ThreatModel.to_sequence_mermaid/1` return `{:ok, text}`, or `{:error, errors}` when the model does not validate. Names longer than 18 characters wrap with `<br/>`.

```elixir
{:ok, dfd} = MAL.ThreatModel.to_dfd_mermaid(model)
{:ok, sequence} = MAL.ThreatModel.to_sequence_mermaid(model)
```

The data-flow diagram puts each element in its boundary. Merged responses share the request's edge:

```mermaid
flowchart LR
subgraph b1["Internet"]
  n4["User"]
end
subgraph b2["Server/DB"]
  n6["SQL Database"]
  n7["Real Identity<br/>Database"]
  n11["Moderation Agent"]
end
subgraph b3["AWS VPC"]
  n5["Web Server"]
  n8["AWS Lambda"]
  n9["Comment<br/>Moderation LLM"]
  n10["AI Writing<br/>Assistant"]
end
n6 -->|Database verify<br/>real user identity| n7
n4 -->|User enters<br/>comments (*)<br/>Show comments (*)| n5
n5 -->|Insert query with<br/>comments<br/>Retrieve comments| n6
n8 -->|Serverless<br/>function<br/>periodically<br/>cleans DB| n6
n5 -->|Send comment for<br/>moderation<br/>Moderation verdict| n9
n5 -->|Request AI<br/>comment assistance<br/>Return AI<br/>suggestion| n10
n11 -->|Agent queries<br/>user comment<br/>history| n6
```

The sequence diagram lists participants in declaration order and draws a response with a dashed arrow:

```mermaid
sequenceDiagram
actor n4 as User
participant n5 as Web Server
database n6 as SQL Database
database n7 as Real Identity Database
participant n8 as AWS Lambda
participant n9 as Comment Moderation LLM
participant n10 as AI Writing Assistant
participant n11 as Moderation Agent
n6->>n7: Database verify real user identity
n4->>n5: User enters comments (*)
n5-->>n4: Show comments (*)
n5->>n6: Insert query with comments
n6-->>n5: Retrieve comments
n8->>n6: Serverless function periodically cleans DB
n5->>n9: Send comment for moderation
n9-->>n5: Moderation verdict
n5->>n10: Request AI comment assistance
n10-->>n5: Return AI suggestion
n11->>n6: Agent queries user comment history
```

## Report

`MAL.Threat.report/1` renders the Markdown report from pytm's template. The tables start like this:

```elixir
report = MAL.Threat.report(analysis)
```

```text
## Dataflows

| Name | From | To | Data | Protocol | Port |
| --- | --- | --- | --- | --- | --- |
| Database verify real user identity | SQL Database | Real Identity Database | Token verifying user identity |  | -1 |
| User enters comments (*) | User | Web Server | Comments in HTML or Markdown |  | -1 |
```

The protocol and port columns show the prepared flow, not the values passed to `flow/5`. `prepare/1` gives a request flow the sink's protocol, destination port, and `isEncrypted` control. It gives a response flow the source's protocol, source port, and `isEncrypted` control. That is pytm's `_safeset`. The servers and datastores in `tm.py` set no protocol and no port, so the request flows show an empty protocol and pytm's default port `-1`.

The report then lists each finding in a `<details>` block with its target, severity, example, mitigations, and references.

## Mix tasks

`mix mal.threat.dfd`, `mix mal.threat.seq`, `mix mal.threat.report`, and `mix mal.threat.json` read the same JSON shape. `mix mal.threat.describe Server` describes a class. `mix mal.threat.rule INP03` prints one rule. None of these tasks starts Python.
