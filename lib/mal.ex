defmodule MAL do
  @moduledoc """
  Elixir library for the [Meta Attack Language](https://mal-lang.org).

  Version 0.2.0 parses and validates the MAL subset documented in
  `docs/COMPATIBILITY.md`, loads an instance model, and builds the
  logical attack graph. Load a language with `MAL.Language.load/1`,
  a model with `MAL.Model.load/1`, and the graph with
  `MAL.AttackGraph.generate/3`.

  The library defines no behaviours and no callbacks. The public types
  are the structs under `MAL.Language`, `MAL.Model`, and `MAL.AttackGraph`.

  This project is independent of the mal-lang organization. It is not
  an official mal-lang or Foreseeti release.
  """
end
