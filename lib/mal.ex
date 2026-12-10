defmodule MAL do
  @moduledoc """
  Elixir library for the [Meta Attack Language](https://mal-lang.org).

  Version 0.3.0 parses and validates the MAL subset documented in
  `docs/COMPATIBILITY.md`, loads an instance model, builds the logical
  attack graph, and evaluates a pytm architecture. Load a language with
  `MAL.Language.load/1`, a model with `MAL.Model.load/1`, and the graph
  with `MAL.AttackGraph.generate/3`. Load an architecture with
  `MAL.ThreatModel.load/1` and evaluate it with `MAL.Threat.evaluate/2`.
  A finding is not an attack-graph node.

  The library defines no behaviours and no callbacks. The public types
  are the structs under `MAL.Language`, `MAL.Model`, `MAL.AttackGraph`,
  `MAL.Threat`, and `MAL.ThreatModel`.

  This project is independent of the mal-lang organization. It is not
  an official mal-lang or Foreseeti release.
  """
end
