defmodule MAL.DoctestTest do
  use ExUnit.Case, async: true

  doctest MAL.Language
  doctest MAL.Language.DSL
  doctest MAL.Language.Parser
  doctest MAL.Language.Validator
  doctest MAL.Language.Error
  doctest MAL.Language.Span
  doctest MAL.Language.Define
  doctest MAL.Language.Cardinality
  doctest MAL.Language.Reach
  doctest MAL.Language.Asset
  doctest MAL.Language.AttackStep
  doctest MAL.Language.Category
  doctest MAL.Language.Association
  doctest MAL.Language.Endpoint
  doctest MAL.Model
  doctest MAL.Model.DSL
  doctest MAL.Model.Asset
  doctest MAL.Model.Attacker
  doctest MAL.Model.EntryPoint
  doctest MAL.Model.Metadata
  doctest MAL.Model.Error
  doctest MAL.AttackGraph
  doctest MAL.AttackGraph.Node
  doctest MAL.AttackGraph.Error
end
