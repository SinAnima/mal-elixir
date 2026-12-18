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
  doctest MAL.Simulation
  doctest MAL.Simulation.Report
  doctest MAL.Simulation.Comparison
  doctest MAL.ThreatModel
  doctest MAL.ThreatModel.Element
  doctest MAL.ThreatModel.Data
  doctest MAL.ThreatModel.Assumption
  doctest MAL.ThreatModel.Override
  doctest MAL.Threat
  doctest MAL.Threat.Rule
  doctest MAL.Threat.Finding
  doctest MAL.Threat.Analysis
  doctest MAL.Threat.Error
  doctest MAL.Threat.Rules
end
