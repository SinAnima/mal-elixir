defmodule MAL.AttackGraphTest do
  use ExUnit.Case, async: true

  alias MAL.Language.Reach

  test "an OR step is reached from any parent, and an AND step needs every parent" do
    language =
      language([
        step("a", :or, ["goal"]),
        step("b", :or, ["goal"]),
        step("goal", :and, [])
      ])

    one = graph(language, [1], ["a"])
    assert reached_names(one) == MapSet.new(["a"])
    assert [%{members: members}] = one.groups
    assert length(members) == 2

    both = graph(language, [1], ["a", "b"])
    assert reached_names(both) == MapSet.new(["a", "b", "goal"])
    [derivation] = both.provenance[fetch!(both, "goal").id]
    assert derivation.grounds |> Enum.map(&elem(&1, 0)) |> Enum.sort() == ["reached", "reached"]
  end

  test "a diamond shares one root and an unseeded cycle is not a proof" do
    language =
      language([
        step("root", :or, ["left", "right"]),
        step("left", :or, ["tip"]),
        step("right", :or, ["tip"]),
        step("tip", :or, [])
      ])

    graph = graph(language, [1], ["root"])
    assert reached_names(graph) == MapSet.new(["root", "left", "right", "tip"])
    root = fetch!(graph, "root").id

    for name <- ["left", "right"] do
      grounds = Enum.flat_map(graph.provenance[fetch!(graph, name).id], & &1.grounds)
      assert {"reached", {root}} in grounds
    end

    cycle = language([step("a", :or, ["b"]), step("b", :or, ["a"])])
    seeded = graph(cycle, [1], ["a"])
    assert reached_names(seeded) == MapSet.new(["a", "b"])
    assert Enum.any?(seeded.provenance[fetch!(seeded, "a").id], &(not &1.cycle))
    assert Enum.any?(seeded.provenance[fetch!(seeded, "a").id], & &1.cycle)

    unseeded = graph(cycle, [1], [])
    assert unseeded.reached == MapSet.new()
  end

  test "defense defaults follow the step text, and an instance value overrides it" do
    enabled =
      language([
        MAL.Language.attack_step("lock", :defense, [MAL.Language.reach("open")], ttc: "Enabled"),
        step("open", :or, [])
      ])

    disabled =
      language([
        MAL.Language.attack_step("lock", :defense, [MAL.Language.reach("open")], ttc: "Disabled"),
        step("open", :or, [])
      ])

    plain = language([step("lock", :defense, ["open"]), step("open", :or, [])])

    assert reached_names(graph(enabled, [1], [], %{})) == MapSet.new()

    assert reached_names(graph(enabled, [1], [], %{"lock" => 0.0})) ==
             MapSet.new(["lock", "open"])

    assert reached_names(graph(enabled, [1], [], %{"lock" => 0.5})) == MapSet.new()
    assert reached_names(graph(disabled, [1], [], %{})) == MapSet.new(["lock", "open"])
    assert reached_names(graph(plain, [1], [], %{})) == MapSet.new(["lock", "open"])

    bernoulli =
      language([
        MAL.Language.attack_step("lock", :defense, [], ttc: "Bernoulli(0.5)"),
        step("open", :or, [])
      ])

    model =
      MAL.Model.new(
        [MAL.Model.asset(1, "host", "Machine")],
        [],
        MAL.Model.metadata("demo", "1.0.0", "Demo")
      )

    assert {:error, [error]} = MAL.Model.validate(model, bernoulli)
    assert error.construct == "defense"
    assert error.message =~ "Bernoulli"

    out =
      MAL.Model.new(
        [MAL.Model.asset(1, "host", "Machine", defenses: %{"lock" => 2.0})],
        [],
        MAL.Model.metadata("demo", "1.0.0", "Demo")
      )

    assert {:error, [error]} = MAL.Model.validate(out, plain)
    assert error.message =~ "0.0 and 1.0"
  end

  test "a defense that is on blocks its consequence, and one that is off does not" do
    language = language([step("lock", :defense, ["open"]), step("open", :or, [])])

    off = graph(language, [1], [], %{"lock" => 0.0})
    assert reached_names(off) == MapSet.new(["lock", "open"])

    on = graph(language, [1], [], %{"lock" => 1.0})
    assert on.reached == MapSet.new()
    assert Map.values(on.defenses) == [1.0]
  end

  test "existence and absence follow whether the requirement matches" do
    language =
      language(
        [
          required("present", :existence, "next", {:var, "other"}),
          required("gone", :absence, "next", {:var, "other"}),
          step("next", :or, [])
        ],
        [
          MAL.Language.association(
            "Rel",
            MAL.Language.endpoint("Machine", "near", MAL.Language.cardinality(0, nil)),
            MAL.Language.endpoint("Machine", "other", MAL.Language.cardinality(0, nil))
          )
        ]
      )

    empty = graph(language, [1], [])
    assert reached?(empty, 1, "gone")
    assert reached?(empty, 1, "next")
    refute reached?(empty, 1, "present")

    linked = linked_graph(language)
    assert reached?(linked, 1, "present")
    assert reached?(linked, 1, "next")
    refute reached?(linked, 1, "gone")
  end

  test "transitive reaches, lets, and type filters ground the same assets" do
    assoc =
      MAL.Language.association(
        "Chain",
        MAL.Language.endpoint("Machine", "prev", MAL.Language.cardinality(0, nil)),
        MAL.Language.endpoint("Machine", "next", MAL.Language.cardinality(0, nil))
      )

    star =
      language(
        [
          step("start", :or, [%Reach{step: "start", expr: {:star, {:var, "next"}}}]),
          step("both", :or, [
            %Reach{step: "start", expr: {:union, {:var, "next"}, {:var, "prev"}}}
          ]),
          step("shared", :or, [
            %Reach{
              step: "start",
              expr: {:intersect, {:var, "next"}, {:union, {:var, "next"}, {:var, "prev"}}}
            }
          ]),
          step("onlyPrev", :or, [
            %Reach{
              step: "start",
              expr: {:diff, {:union, {:var, "next"}, {:var, "prev"}}, {:var, "next"}}
            }
          ])
        ],
        [assoc]
      )

    graph = chain_graph(star, ["start"])
    assert children(graph, 0, "start") == [{0, "start"}, {1, "start"}, {2, "start"}]
    assert children(graph, 1, "both") == [{0, "start"}, {2, "start"}]
    assert children(graph, 1, "shared") == [{2, "start"}]
    assert children(graph, 1, "onlyPrev") == [{0, "start"}]

    let_asset =
      MAL.Language.asset(
        "Machine",
        [step("start", :or, [%Reach{step: "start", expr: {:call, "friends"}}])],
        lets: [%{name: "friends", expr: {:var, "next"}, span: nil}]
      )

    let_graph = chain_graph(language([let_asset], [assoc]), ["start"])
    assert children(let_graph, 0, "start") == [{1, "start"}]

    info = MAL.Language.asset("Information", [])
    data = MAL.Language.asset("Data", [step("take", :or, [])], parent: "Information")
    note = MAL.Language.asset("Note", [], parent: "Information")

    holder =
      MAL.Language.asset("Holder", [
        step("go", :or, [%Reach{step: "take", expr: {:filter, {:var, "item"}, "Data"}}])
      ])

    filter_language =
      MAL.Language.new(
        [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
        [MAL.Language.category("C", [info, data, note, holder])],
        [
          MAL.Language.association(
            "Holds",
            MAL.Language.endpoint("Holder", "holder", MAL.Language.cardinality(0, nil)),
            MAL.Language.endpoint("Information", "item", MAL.Language.cardinality(0, nil))
          )
        ]
      )

    model =
      MAL.Model.new(
        [
          MAL.Model.asset(0, "box", "Holder",
            associations: %{"item" => [%{id: 1, name: "row"}, %{id: 2, name: "note"}]}
          ),
          MAL.Model.asset(1, "row", "Data", associations: %{"holder" => [%{id: 0, name: "box"}]}),
          MAL.Model.asset(2, "note", "Note", associations: %{"holder" => [%{id: 0, name: "box"}]})
        ],
        [MAL.Model.attacker(3, "Attacker", [MAL.Model.entry_point("box", 0, ["go"])])],
        meta()
      )

    assert {:ok, filtered} = MAL.AttackGraph.generate(model, filter_language)
    assert children(filtered, 0, "go") == [{1, "take"}]
  end

  test "an override replaces the parent reach" do
    parent =
      MAL.Language.asset("Machine", [
        step("old", :or, []),
        step("s", :or, ["old"])
      ])

    child =
      MAL.Language.asset(
        "Host",
        [step("new", :or, []), step("s", :or, ["new"])],
        parent: "Machine"
      )

    language =
      MAL.Language.new(
        [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
        [MAL.Language.category("C", [parent, child])],
        []
      )

    assert {:ok, graph} = instance(language, "Host", ["s"])
    assert children(graph, 1, "s") == [{1, "new"}]
  end

  test "mermaid is stable and names each node once" do
    language = language([step("a", :or, ["b"]), step("b", :or, ["a"])])
    assert {:ok, graph} = instance(language, "Machine", ["a"])
    text = MAL.AttackGraph.to_mermaid(graph)
    assert text == MAL.AttackGraph.to_mermaid(graph)
    assert String.starts_with?(text, "flowchart LR\n")
    assert String.ends_with?(text, "\n")

    for node <- graph.nodes do
      assert length(String.split(text, "n#{node.id}[")) == 2
    end

    for %{from: from, to: to} <- graph.edges do
      assert text =~ "n#{from} --> n#{to}"
    end
  end

  test "the simple example matches the mal-toolbox attack graph" do
    assert_attack_graph(
      "test/fixtures/upstream/mal-toolbox/simple_example_model.yml",
      "test/fixtures/upstream/mal-toolbox/simple_example_attackgraph.yml",
      "test/fixtures/upstream/mal-toolbox/simple_example_viable.txt",
      545,
      783,
      159
    )
  end

  test "the toolbox application model matches a fresh coreLang attack graph" do
    assert_attack_graph(
      "test/fixtures/upstream/mal-toolbox/application_model.yml",
      "test/fixtures/upstream/mal-toolbox/application_attackgraph.yml",
      "test/fixtures/upstream/mal-toolbox/application_viable.txt",
      142,
      nil,
      nil
    )
  end

  test "viability keeps a parentless step and a fractional defense" do
    language =
      language([
        MAL.Language.attack_step("lock", :defense, [MAL.Language.reach("open")],
          ttc: "Bernoulli(0.5)"
        ),
        step("open", :or, []),
        step("alone", :or, [])
      ])

    model =
      MAL.Model.new(
        [MAL.Model.asset(1, "host", "Machine", defenses: %{"lock" => 0.5})],
        [],
        MAL.Model.metadata("demo", "1.0.0", "Demo")
      )

    assert {:ok, graph} = MAL.AttackGraph.generate(model, language)
    lock = fetch!(graph, "lock")
    alone = fetch!(graph, "alone")
    assert lock.ttc == %{"type" => "function", "name" => "Bernoulli", "arguments" => [0.5]}
    refute MapSet.member?(graph.reached, alone.id)
    assert MapSet.member?(graph.viable, alone.id)
    refute MapSet.member?(graph.reached, lock.id)
    assert MapSet.member?(graph.viable, lock.id)
  end

  test "a missing target and a graph past the node limit are errors" do
    language = language([step("s", :or, ["missing"])])

    assert {:error, [%{construct: "attack_step", asset_id: 1, step: "s"}]} =
             instance(language, "Machine", [])

    assert {:error, [%{construct: "limit"}]} =
             instance(language([step("s", :or, [])]), "Machine", [], limit: 0)
  end

  defp reached?(graph, asset_id, step) do
    {:ok, node} = MAL.AttackGraph.fetch(graph, asset_id, step)
    MapSet.member?(graph.reached, node.id)
  end

  defp reached_names(graph) do
    graph.nodes
    |> Enum.filter(&MapSet.member?(graph.reached, &1.id))
    |> MapSet.new(& &1.step)
  end

  defp fetch!(graph, step) do
    {:ok, node} = MAL.AttackGraph.fetch(graph, 1, step)
    node
  end

  defp children(graph, asset_id, step) do
    {:ok, node} = MAL.AttackGraph.fetch(graph, asset_id, step)

    node.children
    |> Enum.map(fn id ->
      child = Enum.find(graph.nodes, &(&1.id == id))
      {child.asset_id, child.step}
    end)
  end

  defp graph(language, ids, entry, defenses \\ %{}) do
    {:ok, graph} = instance(language, "Machine", entry, defenses: defenses)
    assert Enum.map(ids, & &1) == ids
    graph
  end

  defp instance(language, type, entry, opts \\ []) do
    defenses = Keyword.get(opts, :defenses, %{})
    limit = Keyword.get(opts, :limit, 10_000)

    model =
      MAL.Model.new(
        [MAL.Model.asset(1, "host", type, defenses: defenses)],
        [MAL.Model.attacker(2, "Attacker", [MAL.Model.entry_point("host", 1, entry)])],
        meta()
      )

    MAL.AttackGraph.generate(model, language, limit: limit)
  end

  defp linked_graph(language) do
    model =
      MAL.Model.new(
        [
          MAL.Model.asset(1, "host", "Machine",
            associations: %{"other" => [%{id: 4, name: "peer"}]}
          ),
          MAL.Model.asset(4, "peer", "Machine",
            associations: %{"near" => [%{id: 1, name: "host"}]}
          )
        ],
        [],
        meta()
      )

    {:ok, graph} = MAL.AttackGraph.generate(model, language)
    graph
  end

  defp chain_graph(language, entry) do
    model =
      MAL.Model.new(
        [
          MAL.Model.asset(0, "a", "Machine", associations: %{"next" => [%{id: 1, name: "b"}]}),
          MAL.Model.asset(1, "b", "Machine",
            associations: %{
              "prev" => [%{id: 0, name: "a"}],
              "next" => [%{id: 2, name: "c"}]
            }
          ),
          MAL.Model.asset(2, "c", "Machine", associations: %{"prev" => [%{id: 1, name: "b"}]})
        ],
        [MAL.Model.attacker(3, "Attacker", [MAL.Model.entry_point("a", 0, entry)])],
        meta()
      )

    {:ok, graph} = MAL.AttackGraph.generate(model, language)
    graph
  end

  defp language(assets, associations \\ [])

  defp language(assets, associations) when is_list(assets) do
    specs =
      if match?([%MAL.Language.Asset{} | _], assets),
        do: assets,
        else: [MAL.Language.asset("Machine", assets)]

    built(specs, associations)
  end

  defp built(assets, associations) do
    MAL.Language.new(
      [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      [MAL.Language.category("C", assets)],
      associations
    )
  end

  defp step(name, kind, targets) do
    reaches =
      Enum.map(targets, fn
        %Reach{} = reach -> reach
        target -> %Reach{step: target}
      end)

    MAL.Language.attack_step(name, kind, reaches)
  end

  defp required(name, kind, target, expr) do
    MAL.Language.attack_step(name, kind, [%Reach{step: target}],
      preconditions: [%{expr: expr, span: nil}]
    )
  end

  defp meta, do: MAL.Model.metadata("demo", "1.0.0", "Demo")

  defp label(node), do: "#{node.asset_name}:#{node.step}"

  defp kind_name(:or), do: "or"
  defp kind_name(:and), do: "and"
  defp kind_name(:defense), do: "defense"
  defp kind_name(:existence), do: "exist"
  defp kind_name(:absence), do: "notExist"

  defp assert_attack_graph(model_path, graph_path, viable_path, nodes, edges, groups) do
    assert {:ok, language} = MAL.Language.load("test/fixtures/upstream/coreLang/main.mal")
    assert {:ok, model} = MAL.Model.load(model_path)
    assert {:ok, graph} = MAL.AttackGraph.generate(model, language)
    oracle = yaml_steps(graph_path)
    by_id = Map.new(graph.nodes, &{&1.id, &1})

    if nodes, do: assert(length(graph.nodes) == nodes)
    if edges, do: assert(length(graph.edges) == edges)
    if groups, do: assert(length(graph.groups) == groups)

    ours =
      Map.new(graph.nodes, fn node ->
        {label(node), kind_name(node.kind)}
      end)

    assert map_size(ours) == map_size(oracle)
    assert MapSet.new(Map.keys(ours)) == MapSet.new(Map.keys(oracle))

    Enum.each(ours, fn {name, kind} ->
      assert oracle[name]["type"] == kind, name

      assert graph.nodes |> Enum.find(&(label(&1) == name)) |> Map.fetch!(:ttc) ==
               oracle[name]["ttc"]
    end)

    our_edges =
      MapSet.new(graph.edges, fn %{from: from, to: to} ->
        {label(by_id[from]), label(by_id[to])}
      end)

    their_edges =
      Enum.reduce(oracle, MapSet.new(), fn {name, node}, acc ->
        Enum.reduce(node["children"] || %{}, acc, fn {_id, child}, acc ->
          MapSet.put(acc, {name, child})
        end)
      end)

    assert our_edges == their_edges

    Enum.each(graph.groups, fn group ->
      node = by_id[group.id]
      parents = oracle[label(node)]["parents"] || %{}

      assert MapSet.new(Map.values(parents)) ==
               MapSet.new(Enum.map(group.members, &label(by_id[&1])))
    end)

    assert_entry_points(model, graph)

    viable =
      viable_path
      |> File.read!()
      |> String.split("\n", trim: true)
      |> MapSet.new()

    ours_viable = MapSet.new(graph.viable, &label(by_id[&1]))
    assert ours_viable == viable
  end

  defp assert_entry_points(model, graph) do
    Enum.each(model.attackers, &assert_attacker_reached(graph, &1))
  end

  defp assert_attacker_reached(graph, attacker) do
    Enum.each(attacker.entry_points, &assert_point_reached(graph, &1))
  end

  defp assert_point_reached(graph, point) do
    Enum.each(point.steps, fn step ->
      {:ok, node} = MAL.AttackGraph.fetch(graph, point.asset_id, step)
      assert MapSet.member?(graph.reached, node.id)
    end)
  end

  defp yaml_steps(path) do
    Application.ensure_all_started(:yamerl)

    [doc] =
      path
      |> File.read!()
      |> then(&:yamerl_constr.string(&1, detailed_constr: true))

    yaml_node(doc)["attack_steps"]
  end

  defp yaml_node({:yamerl_doc, root}), do: yaml_node(root)

  defp yaml_node({:yamerl_map, _, _, _, pairs}) do
    Map.new(pairs, fn {key, value} -> {yaml_node(key), yaml_node(value)} end)
  end

  defp yaml_node({:yamerl_seq, _, _, _, items, _}), do: Enum.map(items, &yaml_node/1)
  defp yaml_node({:yamerl_str, _, _, _, text}) when is_list(text), do: List.to_string(text)
  defp yaml_node({:yamerl_str, _, _, _, text}), do: text
  defp yaml_node({:yamerl_int, _, _, _, value}), do: value
  defp yaml_node({:yamerl_bool, _, _, _, value}), do: value
  defp yaml_node({:yamerl_null, _, _, _}), do: nil
  defp yaml_node({:yamerl_null, _, _, _, _}), do: nil
  defp yaml_node({:yamerl_float, _, _, _, value}), do: value

  defp yaml_node(other) when is_tuple(other) do
    raise "unexpected YAML node #{inspect(elem(other, 0))}"
  end
end
