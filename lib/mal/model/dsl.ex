defmodule MAL.Model.DSL do
  @moduledoc """
  The `use MAL.Model` declaration syntax.

  `use MAL.Model, language: SomeLanguage` checks the declaration against
  `SomeLanguage.language/0` while the module compiles. The module then
  defines `model/0`. Atoms used as names are converted with
  `Atom.to_string/1`. Write `:Application`, not `Application`.

  `asset/4` contains `link/3` and `defense/2`. `attacker/3` contains
  `entry_point/3`. A macro used outside its parent raises `CompileError`.
  """

  @doc """
  Declares the model header.

  ## Arguments

  `lang_id`, `lang_version`, and `name` are binaries or atoms.

  ## Returns

  Quoted code that stores the header on the calling module.

  ## Raises

  `CompileError` when a value is not a binary or an atom.

  ## Examples

      iex> previous = Code.get_compiler_option(:ignore_module_conflict)
      iex> Code.put_compiler_option(:ignore_module_conflict, true)
      iex> code = ~s(defmodule DocModelMeta do\\n  use MAL.Language\\n  define id: "demo", version: "1.0.0"\\n  category "C" do\\n    asset "Machine" do\\n    end\\n  end\\nend\\ndefmodule DocModel do\\n  use MAL.Model, language: DocModelMeta\\n  metadata "demo", "1.0.0", "Demo"\\n  asset 1, "host", "Machine" do\\n  end\\nend)
      iex> [{_lang, _}, {mod, _}] = Code.compile_string(code)
      iex> result = mod.model().metadata.name
      iex> Code.put_compiler_option(:ignore_module_conflict, previous)
      iex> result
      "Demo"

  """
  @spec metadata(String.t() | atom(), String.t() | atom(), String.t() | atom()) :: Macro.t()
  defmacro metadata(lang_id, lang_version, name) do
    lang_id = text!(lang_id, __CALLER__, "lang_id")
    lang_version = text!(lang_version, __CALLER__, "lang_version")
    name = text!(name, __CALLER__, "name")

    quote do
      @mal_model_meta {unquote(lang_id), unquote(lang_version), unquote(name)}
    end
  end

  @doc """
  Declares an asset instance and the links and defenses in its block.

  ## Arguments

  `id` is an integer. `name` and `type` are binaries or atoms.

  ## Returns

  Quoted code that appends the asset. The caller must `use MAL.Model`.

  ## Raises

  `CompileError` when `id` is not an integer or a name is not text.

  ## Examples

      iex> previous = Code.get_compiler_option(:ignore_module_conflict)
      iex> Code.put_compiler_option(:ignore_module_conflict, true)
      iex> code = ~s(defmodule DocModelAssetLang do\\n  use MAL.Language\\n  define id: "demo", version: "1.0.0"\\n  category "C" do\\n    asset "Machine" do\\n      step "connect", :or\\n    end\\n  end\\nend\\ndefmodule DocModelAsset do\\n  use MAL.Model, language: DocModelAssetLang\\n  metadata "demo", "1.0.0", "Demo"\\n  asset 1, "host", "Machine" do\\n  end\\nend)
      iex> [{_lang, _}, {mod, _}] = Code.compile_string(code)
      iex> result = hd(mod.model().assets).type
      iex> Code.put_compiler_option(:ignore_module_conflict, previous)
      iex> result
      "Machine"

  """
  @spec asset(integer(), String.t() | atom(), String.t() | atom(), keyword()) :: Macro.t()
  defmacro asset(id, name, type, do: body) do
    id = integer!(id, __CALLER__, "asset id")
    name = text!(name, __CALLER__, "asset name")
    type = text!(type, __CALLER__, "asset type")

    quote do
      Module.put_attribute(__MODULE__, :mal_links_tmp, [])
      Module.put_attribute(__MODULE__, :mal_defenses_tmp, [])
      unquote(body)
      links = Module.get_attribute(__MODULE__, :mal_links_tmp) |> Enum.reverse()
      defenses = Module.get_attribute(__MODULE__, :mal_defenses_tmp) |> Enum.reverse()
      Module.delete_attribute(__MODULE__, :mal_links_tmp)
      Module.delete_attribute(__MODULE__, :mal_defenses_tmp)

      Module.put_attribute(
        __MODULE__,
        :mal_model_assets,
        {unquote(id), unquote(name), unquote(type), links, defenses}
      )
    end
  end

  @doc """
  Declares one link inside `asset/4`.

  ## Arguments

  `role` is a binary or an atom. `id` is the other asset's integer id.
  `name` is that asset's name.

  ## Raises

  `CompileError` when the call is outside `asset/4`.

  ## Examples

      iex> code = ~s(defmodule DocLinkOutside do\\n  use MAL.Model, language: Missing\\n  link "hostApp", 0, "OS App"\\nend)
      iex> Code.compile_string(code)
      ** (CompileError) nofile:3: link/3 must be inside asset/4

  """
  @spec link(String.t() | atom(), integer(), String.t() | atom()) :: Macro.t()
  defmacro link(role, id, name) do
    role = text!(role, __CALLER__, "role")
    id = integer!(id, __CALLER__, "link id")
    name = text!(name, __CALLER__, "link name")
    file = __CALLER__.file
    line = __CALLER__.line

    quote do
      unless Module.has_attribute?(__MODULE__, :mal_links_tmp) do
        raise CompileError,
          file: unquote(file),
          line: unquote(line),
          description: "link/3 must be inside asset/4"
      end

      links = Module.get_attribute(__MODULE__, :mal_links_tmp) || []

      Module.put_attribute(__MODULE__, :mal_links_tmp, [
        {unquote(role), unquote(id), unquote(name)} | links
      ])
    end
  end

  @doc """
  Declares a defense value inside `asset/4`.

  ## Arguments

  `name` is a binary or an atom. `value` is a float or an integer.
  An integer is stored as a float.

  ## Raises

  `CompileError` when the call is outside `asset/4`.

  ## Examples

      iex> previous = Code.get_compiler_option(:ignore_module_conflict)
      iex> Code.put_compiler_option(:ignore_module_conflict, true)
      iex> code = ~s|defmodule DocDefenseLang do\\n  def language do\\n    step = MAL.Language.attack_step("notPresent", :defense, [])\\n    machine = MAL.Language.asset("Machine", [step])\\n    MAL.Language.new([MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")], [MAL.Language.category("C", [machine])], [])\\n  end\\nend\\ndefmodule DocDefense do\\n  use MAL.Model, language: DocDefenseLang\\n  metadata "demo", "1.0.0", "Demo"\\n  asset 1, "host", "Machine" do\\n    defense "notPresent", 1.0\\n  end\\nend|
      iex> [{_lang, _}, {mod, _}] = Code.compile_string(code)
      iex> result = hd(mod.model().assets).defenses["notPresent"]
      iex> Code.put_compiler_option(:ignore_module_conflict, previous)
      iex> result
      1.0

  """
  @spec defense(String.t() | atom(), number()) :: Macro.t()
  defmacro defense(name, value) do
    name = text!(name, __CALLER__, "defense")
    value = float!(value, __CALLER__)
    file = __CALLER__.file
    line = __CALLER__.line

    quote do
      unless Module.has_attribute?(__MODULE__, :mal_defenses_tmp) do
        raise CompileError,
          file: unquote(file),
          line: unquote(line),
          description: "defense/2 must be inside asset/4"
      end

      defenses = Module.get_attribute(__MODULE__, :mal_defenses_tmp) || []

      Module.put_attribute(__MODULE__, :mal_defenses_tmp, [
        {unquote(name), unquote(value)} | defenses
      ])
    end
  end

  @doc """
  Declares an attacker and the entry points in its block.

  ## Arguments

  `id` is an integer. `name` is a binary or an atom.

  ## Examples

      iex> previous = Code.get_compiler_option(:ignore_module_conflict)
      iex> Code.put_compiler_option(:ignore_module_conflict, true)
      iex> code = ~s(defmodule DocAttackerLang do\\n  use MAL.Language\\n  define id: "demo", version: "1.0.0"\\n  category "C" do\\n    asset "Machine" do\\n      step "connect", :or\\n    end\\n  end\\nend\\ndefmodule DocAttacker do\\n  use MAL.Model, language: DocAttackerLang\\n  metadata "demo", "1.0.0", "Demo"\\n  asset 1, "host", "Machine" do\\n  end\\n  attacker 2, "Attacker:2" do\\n    entry_point "host", 1, ["connect"]\\n  end\\nend)
      iex> [{_lang, _}, {mod, _}] = Code.compile_string(code)
      iex> result = hd(mod.model().attackers).entry_points |> hd() |> Map.get(:steps)
      iex> Code.put_compiler_option(:ignore_module_conflict, previous)
      iex> result
      ["connect"]

  """
  @spec attacker(integer(), String.t() | atom(), keyword()) :: Macro.t()
  defmacro attacker(id, name, do: body) do
    id = integer!(id, __CALLER__, "attacker id")
    name = text!(name, __CALLER__, "attacker name")

    quote do
      Module.put_attribute(__MODULE__, :mal_points_tmp, [])
      unquote(body)
      points = Module.get_attribute(__MODULE__, :mal_points_tmp) |> Enum.reverse()
      Module.delete_attribute(__MODULE__, :mal_points_tmp)
      Module.put_attribute(__MODULE__, :mal_model_attackers, {unquote(id), unquote(name), points})
    end
  end

  @doc """
  Declares an entry point inside `attacker/3`.

  ## Arguments

  `name` is a binary or an atom. `asset_id` is an integer. `steps` is a
  list of binaries or atoms.

  ## Raises

  `CompileError` when the call is outside `attacker/3`.

  ## Examples

      iex> code = ~s(defmodule DocPointOutside do\\n  use MAL.Model, language: Missing\\n  entry_point "host", 1, ["connect"]\\nend)
      iex> Code.compile_string(code)
      ** (CompileError) nofile:3: entry_point/3 must be inside attacker/3

  """
  @spec entry_point(String.t() | atom(), integer(), [String.t() | atom()]) :: Macro.t()
  defmacro entry_point(name, asset_id, steps) do
    name = text!(name, __CALLER__, "entry point")
    asset_id = integer!(asset_id, __CALLER__, "asset_id")
    steps = steps!(steps, __CALLER__)
    file = __CALLER__.file
    line = __CALLER__.line

    quote do
      unless Module.has_attribute?(__MODULE__, :mal_points_tmp) do
        raise CompileError,
          file: unquote(file),
          line: unquote(line),
          description: "entry_point/3 must be inside attacker/3"
      end

      points = Module.get_attribute(__MODULE__, :mal_points_tmp) || []

      Module.put_attribute(
        __MODULE__,
        :mal_points_tmp,
        [{unquote(name), unquote(asset_id), unquote(steps)} | points]
      )
    end
  end

  defp text!(value, _caller, _label) when is_binary(value), do: value
  defp text!(value, _caller, _label) when is_atom(value), do: Atom.to_string(value)

  defp text!(value, caller, label) do
    raise CompileError,
      file: caller.file,
      line: caller.line,
      description: "#{label} must be a binary or an atom, got: #{inspect(value)}"
  end

  defp integer!(value, _caller, _label) when is_integer(value), do: value

  defp integer!(value, caller, label) do
    raise CompileError,
      file: caller.file,
      line: caller.line,
      description: "#{label} must be an integer, got: #{inspect(value)}"
  end

  defp float!(value, _caller) when is_float(value), do: value
  defp float!(value, _caller) when is_integer(value), do: value * 1.0

  defp float!(value, caller) do
    raise CompileError,
      file: caller.file,
      line: caller.line,
      description: "defense value must be a number, got: #{inspect(value)}"
  end

  defp steps!(steps, caller) when is_list(steps) do
    Enum.map(steps, &text!(&1, caller, "attack step"))
  end

  defp steps!(value, caller) do
    raise CompileError,
      file: caller.file,
      line: caller.line,
      description: "attack steps must be a list, got: #{inspect(value)}"
  end
end
