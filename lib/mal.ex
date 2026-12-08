defmodule MAL do
  @moduledoc """
  Elixir library for the [Meta Attack Language](https://mal-lang.org).

  Version 0.1.0 parses and validates the MAL subset documented in
  `docs/COMPATIBILITY.md`. It does not construct instance models or compute
  attack graphs. Load a file with `MAL.Language.load/1`, or declare the
  same structure with `use MAL.Language`.

  The library defines no behaviours and no callbacks. The public types
  are the structs under `MAL.Language`.

  This project is independent of the mal-lang organization. It is not
  an official mal-lang or Foreseeti release.
  """
end
