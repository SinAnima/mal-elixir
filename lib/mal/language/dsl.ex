defmodule MAL.Language.DSL do
  @moduledoc """
  The `use MAL.Language` declaration syntax.

  Atoms used as names are converted to binaries with `Atom.to_string/1`.
  Write `:System`, not `System`: a capitalized word without a colon is
  an Elixir alias.
  Cardinalities are `:star` or `"*"` (minimum 0, no maximum), an integer
  (that exact count), or `{min, max}` where `max` may be `:star` or `nil`.

  `category/2` contains `asset/2`. `asset/2` contains `step/3`.
  `reaches/1` belongs in a `step/3` block. A macro used outside its
  parent raises `CompileError` at the call. An attack-step kind other
  than `:or` or `:and`, and a cardinality the macro does not recognize,
  raise `ArgumentError` while the macro expands.

  The module that uses these macros defines `language/0` only after
  `MAL.Language.validate/1` accepts the declaration.
  """

  @name_pattern ~r/\A[A-Za-z0-9_]+\z/

  @doc """
  Declares defines.

  ## Arguments

  `pairs` is a keyword list. Each key is a binary or an atom and becomes
  the define key. Each value is a binary. `define id: "example", version:
  "1.0.0"` is the usual pair. A later `#id` or `#version` replaces the
  earlier value when the language is read with `fetch_define/2`.

  ## Returns

  Quoted attribute assignments. The caller must be a module that
  `use`s `MAL.Language`.

  ## Raises

  `CompileError` when a key is not a MAL name or a value is not a binary.

  ## Examples

      iex> previous = Code.get_compiler_option(:ignore_module_conflict)
      iex> Code.put_compiler_option(:ignore_module_conflict, true)
      iex> code = ~s(defmodule DocDefine do\\n  use MAL.Language\\n  define id: "demo", version: "1.0.0"\\nend)
      iex> [{mod, _bin}] = Code.compile_string(code)
      iex> [id, version] = MAL.Language.defines(mod.language())
      iex> result = {id.key, id.value, version.key, version.value}
      iex> Code.put_compiler_option(:ignore_module_conflict, previous)
      iex> result
      {"id", "demo", "version", "1.0.0"}

      iex> code = ~s(defmodule DocBadDefine do\\n  use MAL.Language\\n  define id: 1\\nend)
      iex> Code.compile_string(code)
      ** (CompileError) nofile:3: define values must be binaries, got: 1

  """
  @spec define(keyword()) :: Macro.t()
  defmacro define(pairs) when is_list(pairs) do
    span = span(__CALLER__)

    entries =
      Enum.map(pairs, fn {key, value} ->
        key = name!(key, __CALLER__)
        value = text!(value, __CALLER__)

        quote do
          @mal_defines {unquote(key), unquote(value), unquote(span)}
        end
      end)

    quote do
      (unquote_splicing(entries))
    end
  end

  @doc """
  Declares a category and the assets in its block.

  ## Arguments

  `name` is a binary or an atom, such as `"System"` or `:System`. A
  capitalized word without a colon is an Elixir alias and is rejected.
  The `do` block contains `asset/2` calls. An empty block is an empty
  category.

  ## Returns

  Quoted code that records the category after the block runs.

  ## Raises

  `CompileError` when `name` is not a MAL name.

  ## Examples

      iex> previous = Code.get_compiler_option(:ignore_module_conflict)
      iex> Code.put_compiler_option(:ignore_module_conflict, true)
      iex> code = ~s(defmodule DocCategory do\\n  use MAL.Language\\n  define id: "demo", version: "1.0.0"\\n  category :System do\\n  end\\nend)
      iex> [{mod, _bin}] = Code.compile_string(code)
      iex> result = Enum.map(MAL.Language.categories(mod.language()), & &1.name)
      iex> Code.put_compiler_option(:ignore_module_conflict, previous)
      iex> result
      ["System"]

      iex> code = ~s(defmodule DocBadCategory do\\n  use MAL.Language\\n  category "bad-name" do\\n  end\\nend)
      iex> Code.compile_string(code)
      ** (CompileError) nofile:3: invalid MAL name: "bad-name"

  """
  @spec category(String.t() | atom(), keyword()) :: Macro.t()
  defmacro category(name, do: body) do
    name = name!(name, __CALLER__)
    span = span(__CALLER__)

    quote do
      scope = Module.get_attribute(__MODULE__, :mal_scope) || []
      Module.put_attribute(__MODULE__, :mal_scope, [:category | scope])
      Module.put_attribute(__MODULE__, :mal_assets_tmp, [])
      unquote(body)
      assets = Module.get_attribute(__MODULE__, :mal_assets_tmp) |> Enum.reverse()
      Module.delete_attribute(__MODULE__, :mal_assets_tmp)
      Module.put_attribute(__MODULE__, :mal_scope, scope)
      @mal_categories {unquote(name), assets, unquote(span)}
    end
  end

  @doc """
  Declares an asset and the steps in its block.

  ## Arguments

  `name` is a binary or an atom. The `do` block contains `step/3` calls.
  The call must sit inside `category/2`.

  ## Returns

  Quoted code that appends the asset to the surrounding category.

  ## Raises

  `CompileError` when the call is outside `category/2`, or when `name`
  is not a MAL name.

  ## Examples

      iex> previous = Code.get_compiler_option(:ignore_module_conflict)
      iex> Code.put_compiler_option(:ignore_module_conflict, true)
      iex> code = ~s(defmodule DocAsset do\\n  use MAL.Language\\n  define id: "demo", version: "1.0.0"\\n  category "System" do\\n    asset "Machine" do\\n    end\\n  end\\nend)
      iex> [{mod, _bin}] = Code.compile_string(code)
      iex> result = Enum.map(MAL.Language.assets(mod.language()), & &1.name)
      iex> Code.put_compiler_option(:ignore_module_conflict, previous)
      iex> result
      ["Machine"]

      iex> code = ~s(defmodule DocOutsideAsset do\\n  use MAL.Language\\n  asset "A" do\\n  end\\nend)
      iex> Code.compile_string(code)
      ** (CompileError) nofile:3: asset/2 must be inside category/2

  """
  @spec asset(String.t() | atom(), keyword()) :: Macro.t()
  defmacro asset(name, do: body) do
    name = name!(name, __CALLER__)
    span = span(__CALLER__)
    file = __CALLER__.file
    line = __CALLER__.line

    quote do
      scope = Module.get_attribute(__MODULE__, :mal_scope) || []

      unless match?([:category | _], scope) do
        raise CompileError,
          file: unquote(file),
          line: unquote(line),
          description: "asset/2 must be inside category/2"
      end

      Module.put_attribute(__MODULE__, :mal_scope, [:asset | scope])
      Module.put_attribute(__MODULE__, :mal_steps_tmp, [])
      unquote(body)
      steps = Module.get_attribute(__MODULE__, :mal_steps_tmp) |> Enum.reverse()
      Module.delete_attribute(__MODULE__, :mal_steps_tmp)
      assets = Module.get_attribute(__MODULE__, :mal_assets_tmp) || []

      Module.put_attribute(__MODULE__, :mal_assets_tmp, [
        {unquote(name), steps, unquote(span)} | assets
      ])

      Module.put_attribute(__MODULE__, :mal_scope, scope)
    end
  end

  @doc """
  Declares an `:or`, `:and`, or `:defense` step.

  ## Arguments

  `name` is a binary or an atom. `kind` is `:or`, `:and`, or `:defense`.
  `:existence` and `:absence` stay in the text frontend, which is where
  `<-` preconditions are written.

  ## Options

  `reaches:` is a list of step names or `role.step` strings. Entries
  may be binaries or atoms. A `do` block of `reaches/1` calls is the
  other form. Use one form. Reaches are one hop. `ttc:` is
  time-to-compromise text or a compiler map. `tags:` is a list of
  binaries. `cia:` is a binary. `info:` is a map. `append:` is a
  boolean. The call must sit inside `asset/2`.

  ## Returns

  Quoted code that appends the step to the surrounding asset.

  ## Raises

  `CompileError` when the call is outside `asset/2`, when `name` is not
  a MAL name, when a reach is not one name or `role.step`, or when an
  option is not one of `reaches`, `ttc`, `tags`, `cia`, `info`, or
  `append`. `ArgumentError` when `kind` is not `:or`, `:and`, or
  `:defense`.

  ## Examples

      iex> previous = Code.get_compiler_option(:ignore_module_conflict)
      iex> Code.put_compiler_option(:ignore_module_conflict, true)
      iex> code = ~s(defmodule DocStep do\\n  use MAL.Language\\n  define id: "demo", version: "1.0.0"\\n  category "System" do\\n    asset "Machine" do\\n      step :connect, :or, reaches: ["compromise"]\\n      step "compromise", :and do\\n        reaches "connect"\\n      end\\n    end\\n  end\\nend)
      iex> [{mod, _bin}] = Code.compile_string(code)
      iex> {:ok, machine} = MAL.Language.fetch_asset(mod.language(), "Machine")
      iex> [connect, compromise] = MAL.Language.steps(machine)
      iex> result = {connect.kind, hd(connect.reaches).step, compromise.kind, hd(compromise.reaches).step}
      iex> Code.put_compiler_option(:ignore_module_conflict, previous)
      iex> result
      {:or, "compromise", :and, "connect"}

      iex> code = ~s(defmodule DocBadKind do\\n  use MAL.Language\\n  category "C" do\\n    asset "A" do\\n      step "s", :xor\\n    end\\n  end\\nend)
      iex> Code.compile_string(code)
      ** (ArgumentError) attack step kind must be :or, :and, or :defense, got: :xor

      iex> code = ~s(defmodule DocOutsideStep do\\n  use MAL.Language\\n  category "C" do\\n    step "s", :or\\n  end\\nend)
      iex> Code.compile_string(code)
      ** (CompileError) nofile:4: step/3 must be inside asset/2

  """
  @spec step(String.t() | atom(), atom(), keyword()) :: Macro.t()
  defmacro step(name, kind, opts \\ []) do
    name = name!(name, __CALLER__)
    kind = kind!(kind)
    options = step_options!(opts, __CALLER__)
    span = span(__CALLER__)
    file = __CALLER__.file
    line = __CALLER__.line

    if Keyword.has_key?(opts, :do) do
      body = Keyword.fetch!(opts, :do)

      quote do
        scope = Module.get_attribute(__MODULE__, :mal_scope) || []

        unless match?([:asset | _], scope) do
          raise CompileError,
            file: unquote(file),
            line: unquote(line),
            description: "step/3 must be inside asset/2"
        end

        Module.put_attribute(__MODULE__, :mal_scope, [:step | scope])
        Module.put_attribute(__MODULE__, :mal_reaches_tmp, [])
        unquote(body)
        reaches = Module.get_attribute(__MODULE__, :mal_reaches_tmp) |> Enum.reverse()
        Module.delete_attribute(__MODULE__, :mal_reaches_tmp)
        steps = Module.get_attribute(__MODULE__, :mal_steps_tmp) || []

        Module.put_attribute(__MODULE__, :mal_steps_tmp, [
          {unquote(name), unquote(kind), reaches, unquote(span), unquote(Macro.escape(options))}
          | steps
        ])

        Module.put_attribute(__MODULE__, :mal_scope, scope)
      end
    else
      reaches =
        opts
        |> Keyword.get(:reaches, [])
        |> Enum.map(&reach_tuple(&1, __CALLER__))

      quote do
        scope = Module.get_attribute(__MODULE__, :mal_scope) || []

        unless match?([:asset | _], scope) do
          raise CompileError,
            file: unquote(file),
            line: unquote(line),
            description: "step/3 must be inside asset/2"
        end

        steps = Module.get_attribute(__MODULE__, :mal_steps_tmp) || []

        Module.put_attribute(__MODULE__, :mal_steps_tmp, [
          {unquote(name), unquote(kind), unquote(Macro.escape(reaches)), unquote(span),
           unquote(Macro.escape(options))}
          | steps
        ])
      end
    end
  end

  @doc """
  Adds one reach target inside a `step/3` block.

  ## Arguments

  `target` is a binary or an atom. A step name is a local reach. Use
  `role.step` for one association hop.

  ## Returns

  Quoted code that appends the reach to the surrounding step.

  ## Raises

  `CompileError` when the call is outside `step/3`, when `target` is not
  a binary or an atom, or when it is not one name or `role.step`.

  ## Examples

      iex> previous = Code.get_compiler_option(:ignore_module_conflict)
      iex> Code.put_compiler_option(:ignore_module_conflict, true)
      iex> code = ~s(defmodule DocReach do\\n  use MAL.Language\\n  define id: "demo", version: "1.0.0"\\n  category "System" do\\n    asset "Machine" do\\n      step "compromise", :or do\\n        reaches "connect"\\n        reaches "storesCreds.access"\\n      end\\n      step "connect", :or\\n    end\\n    asset "Credentials" do\\n      step "access", :or\\n    end\\n  end\\n  association "Storage", {"Machine", "storedOn", {0, 1}}, {"Credentials", "storesCreds", :star}\\nend)
      iex> [{mod, _bin}] = Code.compile_string(code)
      iex> {:ok, machine} = MAL.Language.fetch_asset(mod.language(), "Machine")
      iex> [compromise | _] = MAL.Language.steps(machine)
      iex> result = Enum.map(compromise.reaches, &{&1.role, &1.step})
      iex> Code.put_compiler_option(:ignore_module_conflict, previous)
      iex> result
      [{nil, "connect"}, {"storesCreds", "access"}]

      iex> code = ~s(defmodule DocOutsideReach do\\n  use MAL.Language\\n  category "C" do\\n    asset "A" do\\n      reaches "s"\\n    end\\n  end\\nend)
      iex> Code.compile_string(code)
      ** (CompileError) nofile:5: reaches/1 must be inside step/3

  """
  @spec reaches(String.t() | atom()) :: Macro.t()
  defmacro reaches(target) do
    tuple = reach_tuple(target, __CALLER__)
    file = __CALLER__.file
    line = __CALLER__.line

    quote do
      scope = Module.get_attribute(__MODULE__, :mal_scope) || []

      unless match?([:step | _], scope) do
        raise CompileError,
          file: unquote(file),
          line: unquote(line),
          description: "reaches/1 must be inside step/3"
      end

      reaches = Module.get_attribute(__MODULE__, :mal_reaches_tmp) || []
      Module.put_attribute(__MODULE__, :mal_reaches_tmp, [unquote(Macro.escape(tuple)) | reaches])
    end
  end

  @doc """
  Declares an association.

  ## Arguments

  `name` is a binary or an atom, such as `"Storage"` or `:Storage`. A
  capitalized word without a colon is an Elixir alias and is rejected.
  `left` and `right` are
  `{asset, role, cardinality}`. `asset` and `role` are binaries or atoms.

  `cardinality` is `:star` or `"*"` (minimum 0, no maximum), a
  non-negative integer (that exact count), or `{min, max}`. `max` may
  be a non-negative integer, `:star`, or `nil`. `min` greater than `max`
  is accepted.

  ## Returns

  Quoted code that records the association.

  ## Raises

  `CompileError` when `name`, `asset`, or `role` is not a MAL name.
  `ArgumentError` when `cardinality` is not one of the forms above.

  ## Examples

      iex> previous = Code.get_compiler_option(:ignore_module_conflict)
      iex> Code.put_compiler_option(:ignore_module_conflict, true)
      iex> code = ~s(defmodule DocAssociation do\\n  use MAL.Language\\n  define id: "demo", version: "1.0.0"\\n  category "System" do\\n    asset "Machine" do\\n      step "s", :or\\n    end\\n    asset "Credentials" do\\n      step "access", :or\\n    end\\n  end\\n  association :Storage, {"Machine", "storedOn", {0, 1}}, {"Credentials", "storesCreds", :star}\\nend)
      iex> [{mod, _bin}] = Code.compile_string(code)
      iex> [assoc] = MAL.Language.associations(mod.language())
      iex> result = {assoc.name, assoc.left.cardinality.max, assoc.right.cardinality.max}
      iex> Code.put_compiler_option(:ignore_module_conflict, previous)
      iex> result
      {"Storage", 1, nil}

      iex> code = ~s(defmodule DocBadCardinality do\\n  use MAL.Language\\n  association "S", {"A", "a", :bad}, {"B", "b", 1}\\nend)
      iex> Code.compile_string(code)
      ** (ArgumentError) invalid association cardinality: :bad

  """
  @spec association(String.t() | atom(), tuple(), tuple()) :: Macro.t()
  defmacro association(name, left, right) do
    name = name!(name, __CALLER__)
    span = span(__CALLER__)
    left = endpoint_tuple(left, __CALLER__)
    right = endpoint_tuple(right, __CALLER__)

    quote do
      @mal_associations {unquote(name), unquote(Macro.escape(left)), unquote(Macro.escape(right)),
                         unquote(span)}
    end
  end

  defp span(env), do: {env.file, env.line}

  defp name!(value, env) when is_binary(value) do
    if Regex.match?(@name_pattern, value) do
      value
    else
      compile_error!(env, "invalid MAL name: #{inspect(value)}")
    end
  end

  defp name!(value, env) when is_atom(value), do: name!(Atom.to_string(value), env)

  defp name!(value, env) do
    compile_error!(env, "MAL names must be binaries or atoms, got: #{inspect(value)}")
  end

  defp text!(value, _env) when is_binary(value), do: value

  defp text!(value, env) do
    compile_error!(env, "define values must be binaries, got: #{inspect(value)}")
  end

  defp kind!(:or), do: :or
  defp kind!(:and), do: :and
  defp kind!(:defense), do: :defense

  defp kind!(kind) when kind in [:existence, :absence] do
    raise ArgumentError,
          "attack step kind #{inspect(kind)} is text-only; the macro does not express preconditions"
  end

  defp kind!(value) do
    raise ArgumentError,
          "attack step kind must be :or, :and, or :defense, got: #{inspect(value)}"
  end

  defp step_options!(opts, env) do
    allowed = [:reaches, :do, :ttc, :tags, :cia, :info, :append]

    case Enum.find(Keyword.keys(opts), &(&1 not in allowed)) do
      nil -> Keyword.take(opts, [:ttc, :tags, :cia, :info, :append])
      key -> compile_error!(env, "step/3 does not accept #{inspect(key)}")
    end
  end

  defp reach_tuple(target, env) when is_atom(target), do: reach_tuple(Atom.to_string(target), env)

  defp reach_tuple(target, env) when is_binary(target) do
    span = span(env)

    case String.split(target, ".", parts: 3) do
      [step] ->
        {nil, name!(step, env), span}

      [role, step] ->
        {name!(role, env), name!(step, env), span}

      _other ->
        compile_error!(env, "reach target must be a step or role.step, got: #{inspect(target)}")
    end
  end

  defp reach_tuple(target, env) do
    compile_error!(env, "reach target must be a binary or an atom, got: #{inspect(target)}")
  end

  defp endpoint_tuple({:{}, _, [asset, role, cardinality]}, env) do
    {min, max} = cardinality!(cardinality)
    {name!(asset, env), name!(role, env), min, max, span(env)}
  end

  defp endpoint_tuple({asset, role, cardinality}, env) do
    {min, max} = cardinality!(cardinality)
    {name!(asset, env), name!(role, env), min, max, span(env)}
  end

  defp cardinality!(:star), do: {0, nil}
  defp cardinality!("*"), do: {0, nil}
  defp cardinality!(count) when is_integer(count) and count >= 0, do: {count, count}
  defp cardinality!({min, :star}) when is_integer(min) and min >= 0, do: {min, nil}
  defp cardinality!({min, nil}) when is_integer(min) and min >= 0, do: {min, nil}

  defp cardinality!({min, max})
       when is_integer(min) and is_integer(max) and min >= 0 and max >= 0,
       do: {min, max}

  defp cardinality!(value) do
    raise ArgumentError, "invalid association cardinality: #{inspect(value)}"
  end

  defp compile_error!(env, description) do
    raise CompileError, file: env.file, line: env.line, description: description
  end
end
