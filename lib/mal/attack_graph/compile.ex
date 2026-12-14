defmodule MAL.AttackGraph.Compile do
  @moduledoc false

  alias ExDatalog.{Atom, Explain, Knowledge, Program, Rule, Term}
  alias MAL.AttackGraph.Error
  alias MAL.AttackGraph.Node
  alias MAL.Language.TTC

  @doc false
  @spec reach([Node.t()], MapSet.t(non_neg_integer())) ::
          {:ok, MapSet.t(non_neg_integer()), map()} | {:error, [Error.t()]}
  def reach(nodes, seeds) do
    case program(nodes, seeds) |> ExDatalog.materialize(explain: true) do
      {:ok, %{stats: %{termination: :fixpoint}} = knowledge} ->
        reached = reached_ids(knowledge)
        {:ok, reached, provenance(knowledge, reached)}

      {:ok, %{stats: %{termination: reason}}} ->
        {:error, [%Error{construct: "limit", message: "Datalog evaluation stopped: #{reason}."}]}

      {:error, reason} ->
        {:error,
         [
           %Error{
             construct: "attack_step",
             message: "Datalog evaluation failed: #{inspect(reason)}."
           }
         ]}
    end
  end

  @doc false
  @spec seeds([Node.t()], MAL.Model.t(), map()) :: MapSet.t(non_neg_integer())
  def seeds(nodes, model, defenses) do
    Enum.reduce(nodes, entries(nodes, model), fn node, acc ->
      if base?(node, defenses), do: MapSet.put(acc, node.id), else: acc
    end)
  end

  @doc false
  @spec entries([Node.t()], MAL.Model.t()) :: MapSet.t(non_neg_integer())
  def entries(nodes, model) do
    indexed = Map.new(nodes, &{{&1.asset_id, &1.step}, &1.id})
    Enum.reduce(model.attackers, MapSet.new(), &seed_attacker(&1, &2, indexed))
  end

  defp seed_attacker(attacker, acc, indexed) do
    Enum.reduce(attacker.entry_points, acc, &seed_point(&1, &2, indexed))
  end

  defp seed_point(point, acc, indexed) do
    Enum.reduce(point.steps, acc, fn step, acc ->
      seed_step(indexed, point.asset_id, step, acc)
    end)
  end

  defp seed_step(indexed, asset_id, step, acc) do
    case Map.fetch(indexed, {asset_id, step}) do
      {:ok, id} -> MapSet.put(acc, id)
      :error -> acc
    end
  end

  defp base?(%Node{kind: :defense, id: id, ttc: ttc}, defenses) do
    case Map.get(defenses, id) do
      value when value == 0.0 -> true
      value when is_number(value) and value > 0.0 and value <= 1.0 -> false
      nil -> TTC.disabled?(ttc)
      _other -> false
    end
  end

  defp base?(%Node{kind: :existence, existence: true}, _defenses), do: true
  defp base?(%Node{kind: :absence, existence: false}, _defenses), do: true
  defp base?(_node, _defenses), do: false

  defp program(nodes, seeds) do
    facts =
      Enum.map(seeds, &{"seed", [&1]}) ++
        Enum.flat_map(nodes, fn node ->
          Enum.map(node.children, &{"link", [node.id, &1]})
        end) ++
        Enum.flat_map(nodes, fn
          %Node{kind: :and} -> []
          node -> [{"open", [node.id]}]
        end)

    rules =
      [seed_rule(), open_rule()] ++
        Enum.flat_map(nodes, fn
          %Node{kind: :and, parents: []} -> []
          %Node{kind: :and, id: id, parents: parents} -> [and_rule(id, parents)]
          _node -> []
        end)

    program =
      Program.new()
      |> Program.add_relation("seed", [:atom])
      |> Program.add_relation("link", [:atom, :atom])
      |> Program.add_relation("open", [:atom])
      |> Program.add_relation("reached", [:atom])
      |> Program.add_facts(facts)

    Enum.reduce(rules, program, &Program.add_rule(&2, &1))
  end

  defp seed_rule do
    Rule.new(
      Atom.new("reached", [Term.var("X")]),
      [{:positive, Atom.new("seed", [Term.var("X")])}]
    )
  end

  defp open_rule do
    Rule.new(
      Atom.new("reached", [Term.var("Y")]),
      [
        {:positive, Atom.new("open", [Term.var("Y")])},
        {:positive, Atom.new("link", [Term.var("X"), Term.var("Y")])},
        {:positive, Atom.new("reached", [Term.var("X")])}
      ]
    )
  end

  defp and_rule(id, parents) do
    Rule.new(
      Atom.new("reached", [Term.const(id)]),
      Enum.map(parents, fn parent ->
        {:positive, Atom.new("reached", [Term.const(parent)])}
      end)
    )
  end

  defp reached_ids(knowledge) do
    knowledge
    |> Knowledge.get("reached")
    |> MapSet.new(fn {id} -> id end)
  end

  defp provenance(knowledge, reached) do
    Map.new(reached, fn id ->
      {:ok, trees} = Explain.explain_all(knowledge, "reached", {id})
      {id, Enum.map(trees, &derivation/1)}
    end)
  end

  defp derivation(tree) do
    %{rule_id: tree.rule_id, grounds: tree.grounds, cycle: cycle?(tree)}
  end

  defp cycle?(:base_fact), do: false
  defp cycle?(%{cycle: true}), do: true
  defp cycle?(%{children: children}), do: Enum.any?(children, &cycle?/1)
end
