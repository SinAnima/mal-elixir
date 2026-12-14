# Using coreLang

Version 0.5.0 loads coreLang 1.0.0 as the threat vocabulary and grounds the mal-toolbox models that use it. Time-to-compromise is the compiler value. `MAL.AttackGraph.generate/3` does not sample it. `MAL.Simulation.estimate/2` does.

`MAL.Language.load/1` reads `main.mal`, which includes the rest of the language. The same function reads `org.mal-lang.coreLang-1.0.0.mar`. A file that starts with the zip signature is that archive. A `.mar` path that is not a zip is an archive error.

```elixir
{:ok, language} = MAL.Language.load("test/fixtures/upstream/coreLang/main.mal")
{:ok, application} = MAL.Language.fetch_asset(language, "Application")
true = Enum.any?(MAL.Language.steps(application), &(&1.name == "reverseReach"))

{:ok, archive} =
  MAL.Language.load("test/fixtures/upstream/mal-toolbox/org.mal-lang.coreLang-1.0.0.mar")

{:ok, archived} = MAL.Language.fetch_asset(archive, "Application")
true = Enum.any?(MAL.Language.steps(archived), &(&1.name == "reverseReach"))

{:error, [rejected]} =
  MAL.Language.load_string("""
  #id: "x"
  #version: "1.0.0"
  category C { asset A { | s [Exponentail(0.1)] } }
  """)

"ttc" = rejected.construct
```

`Application` is one of the 19 assets. `reverseReach` is an attack step on that asset. The association `AppExecution` is how one application executes another: field `appExecutedApps` on the host, field `hostApp` on the executed application.

## One application executes another

`test/fixtures/upstream/mal-toolbox/application_model.yml` is the toolbox example. Application 1 executes Application 2. The file has assets and metadata and no attackers, so the attacker list is empty.

```elixir
{:ok, model} = MAL.Model.load("test/fixtures/upstream/mal-toolbox/application_model.yml")
{:ok, graph} = MAL.AttackGraph.generate(model, language)
{:ok, from} = MAL.AttackGraph.fetch(graph, 0, "reverseReach")
{:ok, to} = MAL.AttackGraph.fetch(graph, 1, "attemptReverseReach")
true = Enum.any?(graph.edges, &(&1 == %{from: from.id, to: to.id}))
6 = MapSet.size(graph.reached)
134 = MapSet.size(graph.viable)
142 = length(graph.nodes)
```

`reverseReach` on Application 1 has an edge to `attemptReverseReach` on Application 2. That edge is the grounded `AppExecution` hop. `reached` is the entry-point fixpoint. With no attackers it holds the existence facts and what follows from them, 6 nodes. `viable` is the mal-simulator viability pass with sampling off: 134 of the 142 nodes. A step with no parents is viable. Viability is a different predicate from reachability.

The checked-in `examples/resources/attack_graph.json` in mal-toolbox 1.0.4 has the same 142 nodes, the same children, the same types, and the same time-to-compromise values as a fresh 2.11.0 `generate-attack-graph` of this model against `main.mal`.

## The simple example

`simple_example_model.yml` is the coreLang scenario the toolbox tests load. The attack graph has 545 nodes, 783 edges, and 159 AND groups.

```elixir
{:ok, example} = MAL.Model.load("test/fixtures/upstream/mal-toolbox/simple_example_model.yml")
{:ok, example_graph} = MAL.AttackGraph.generate(example, language)
545 = length(example_graph.nodes)
783 = length(example_graph.edges)
159 = length(example_graph.groups)
459 = MapSet.size(example_graph.viable)
```

Every attacker's entry point is in `reached`. The toolbox YAML for this graph has a `ttc` on every node and no reached field. A defense whose model value is set is `Bernoulli` of that value. The other nodes keep the language value, including `Enabled`, `Disabled`, `HardAndUncertain`, `VeryHardAndUncertain`, and `Exponential`.

## Time to compromise

A bracket is a compiler value: a function, a number, or `+`, `-`, `*`, `/`, and `^`.

```elixir
source = """
#id: "x"
#version: "1.0.0"
category C {
  asset A {
    | s [Exponential(0.01)]
  }
}
"""

{:ok, small} = MAL.Language.load_string(source)
ttc = hd(hd(hd(small.categories).assets).steps).ttc
"Exponential" = ttc["name"]
[rate] = ttc["arguments"]
true = is_float(rate)
```

`MAL.Language.attack_step/4` accepts the same text in `:ttc`, so `ttc: "Enabled"` is the function `Enabled` with no arguments. A defense step whose time-to-compromise is a distribution is a validation error when the model does not set the value. Setting the value stores `Bernoulli` and skips that error. `MAL.AttackGraph.generate/3` does not draw a sample. `MAL.Simulation.estimate/2` does.
