defmodule MAL do
  @moduledoc """
  Elixir library for the [Meta Attack Language](https://mal-lang.org).

  Version 0.5.0 parses and validates the MAL subset documented in
  `docs/COMPATIBILITY.md`, loads an instance model, builds the logical
  attack graph, samples time-to-compromise, and evaluates a pytm
  architecture. `MAL.Language.load/1` reads `.mal` text and a
  mal-langspec 1.0.0 `.mar` archive. `MAL.Model.load/1` reads a model.
  `MAL.AttackGraph.generate/3` returns the structural graph, the steps
  reached from the attackers, and the viability pass. It does not sample.
  `MAL.Simulation.estimate/2` does. Load an architecture with
  `MAL.ThreatModel.load/1` and evaluate it with `MAL.Threat.evaluate/2`.
  A finding is not an attack-graph node.

  The library defines no behaviours and no callbacks. The public types
  are the structs under `MAL.Language`, `MAL.Model`, `MAL.AttackGraph`,
  `MAL.Simulation`, `MAL.Threat`, and `MAL.ThreatModel`.

  This project is independent of the mal-lang organization. It is not
  an official mal-lang or Foreseeti release.
  """
end
