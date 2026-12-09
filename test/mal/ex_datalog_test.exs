defmodule MAL.ExDatalogTest do
  use ExUnit.Case, async: true

  alias ExDatalog.{Atom, Explain, Program, Rule, Term}

  test "the pinned engine keeps both derivations and the grounded conjunction" do
    {:ok, knowledge} =
      Program.new()
      |> Program.add_relation("edge", [:atom, :atom])
      |> Program.add_relation("bridge", [:atom, :atom])
      |> Program.add_relation("path", [:atom, :atom])
      |> Program.add_fact("edge", [:a, :b])
      |> Program.add_fact("bridge", [:a, :b])
      |> Program.add_fact("edge", [:b, :c])
      |> Program.add_fact("edge", [:a, :d])
      |> Program.add_rule(hop("edge"))
      |> Program.add_rule(hop("bridge"))
      |> Program.add_rule(
        Rule.new(
          Atom.new("path", [Term.var("X"), Term.var("Z")]),
          [
            {:positive, Atom.new("edge", [Term.var("X"), Term.var("Y")])},
            {:positive, Atom.new("edge", [Term.var("Y"), Term.var("Z")])}
          ]
        )
      )
      |> ExDatalog.materialize(explain: true)

    {:ok, alternatives} = Explain.explain_all(knowledge, "path", {:a, :b})
    assert Enum.map(alternatives, & &1.rule_id) |> Enum.sort() == [0, 1]

    {:ok, conjunction} = Explain.explain(knowledge, "path", {:a, :c})
    assert conjunction.grounds == [{"edge", {:a, :b}}, {"edge", {:b, :c}}]
  end

  defp hop(relation) do
    Rule.new(
      Atom.new("path", [Term.var("X"), Term.var("Y")]),
      [{:positive, Atom.new(relation, [Term.var("X"), Term.var("Y")])}]
    )
  end
end
