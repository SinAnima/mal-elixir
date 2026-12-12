defmodule MAL.Language do
  @moduledoc """
  A MAL language: defines, categories, assets, attack steps, and associations.

  Version 0.4.0 loads the subset in `docs/COMPATIBILITY.md`. Names from the
  source text are binaries. `load/1` reads a `.mal` file or a
  mal-langspec 1.0.0 `.mar` archive. `load_string/2` reads MAL text.
  Both return `{:ok, language}` or `{:error, errors}`. A file that uses
  a still deferred construct, such as DynaMAL or a detector, is an error.

  `use MAL.Language` declares the same structure from Elixir. The
  macro-built language and the parsed source normalize to the same map.

  ## Fields

  - `defines` is a list of `MAL.Language.Define` in source order.
  - `categories` is a list of `MAL.Language.Category` in source order.
  - `associations` is a list of `MAL.Language.Association` in source order.

  ## Example

      iex> language = MAL.Language.new([MAL.Language.define("id", "demo")], [], [])
      iex> hd(language.defines).value
      "demo"
  """

  alias MAL.Language.Archive
  alias MAL.Language.Asset
  alias MAL.Language.Association
  alias MAL.Language.AttackStep
  alias MAL.Language.Cardinality
  alias MAL.Language.Category
  alias MAL.Language.Chain
  alias MAL.Language.Define
  alias MAL.Language.Endpoint
  alias MAL.Language.Error
  alias MAL.Language.Expr
  alias MAL.Language.Includes
  alias MAL.Language.Inheritance
  alias MAL.Language.Parser
  alias MAL.Language.Reach
  alias MAL.Language.Span
  alias MAL.Language.TTC
  alias MAL.Language.Validator

  @max_bytes 10_485_760
  @name_pattern ~r/\A[A-Za-z0-9_]+\z/

  defstruct defines: [], categories: [], associations: []

  @typedoc "A MAL language: defines, categories, and associations."
  @type t :: %__MODULE__{
          defines: [Define.t()],
          categories: [Category.t()],
          associations: [Association.t()]
        }

  @doc """
  Builds a language from defines, categories, and associations.

  ## Arguments

  `defines`, `categories`, and `associations` are lists. They are stored
  in the order given. This function does not check the lists. Call
  `validate/1` afterwards, or `load/1` when the input is MAL text.

  ## Returns

  A `t:t/0`.

  ## Examples

      iex> language = MAL.Language.new([], [], [])
      iex> {language.defines, language.categories, language.associations}
      {[], [], []}

      iex> language = MAL.Language.new([MAL.Language.define("id", "demo")], [], [])
      iex> hd(language.defines).value
      "demo"

  """
  @spec new([Define.t()], [Category.t()], [Association.t()]) :: t()
  def new(defines, categories, associations)
      when is_list(defines) and is_list(categories) and is_list(associations) do
    %__MODULE__{defines: defines, categories: categories, associations: associations}
  end

  @doc """
  Builds a `#key: "value"` define.

  ## Arguments

  `key` and `value` are binaries. `key` must match `[A-Za-z0-9_]+`.
  A non-binary does not match and raises `FunctionClauseError`.

  ## Options

  `:span` is a `MAL.Language.Span` or `nil`. It defaults to `nil`.
  Other options are ignored.

  ## Returns

  A `MAL.Language.Define`.

  ## Raises

  `ArgumentError` when `key` contains a character outside `[A-Za-z0-9_]+`.

  ## Examples

      iex> define = MAL.Language.define("id", "demo")
      iex> {define.key, define.value, define.span}
      {"id", "demo", nil}

      iex> span = %MAL.Language.Span{line: 1, column: 1}
      iex> MAL.Language.define("version", "1.0.0", span: span).span.line
      1

      iex> MAL.Language.define("bad-name", "x")
      ** (ArgumentError) invalid MAL name: "bad-name"

  """
  @spec define(String.t(), String.t(), keyword()) :: Define.t()
  def define(key, value, opts \\ []) when is_binary(key) and is_binary(value) do
    check_name!(key)
    %Define{key: key, value: value, span: Keyword.get(opts, :span)}
  end

  @doc """
  Builds a category containing `assets` in the order given.

  ## Arguments

  `name` is a binary matching `[A-Za-z0-9_]+`. `assets` is a list of
  `MAL.Language.Asset`. An empty list is an empty category.

  ## Options

  `:span` is a `MAL.Language.Span` or `nil`. It defaults to `nil`.

  ## Returns

  A `MAL.Language.Category`.

  ## Raises

  `ArgumentError` when `name` is not a MAL name.
  `FunctionClauseError` when `name` is not a binary or `assets` is not a list.

  ## Examples

      iex> category = MAL.Language.category("System", [])
      iex> {category.name, category.assets}
      {"System", []}

      iex> asset = MAL.Language.asset("Machine", [])
      iex> hd(MAL.Language.category("System", [asset]).assets).name
      "Machine"

  """
  @spec category(String.t(), [Asset.t()], keyword()) :: Category.t()
  def category(name, assets, opts \\ []) when is_binary(name) and is_list(assets) do
    check_name!(name)
    %Category{name: name, assets: assets, span: Keyword.get(opts, :span)}
  end

  @doc """
  Builds an asset whose attack steps are in the order given.

  ## Arguments

  `name` is a binary matching `[A-Za-z0-9_]+`. `steps` is a list of
  `MAL.Language.AttackStep`. Names stay binaries.

  ## Options

  `:span` is a `MAL.Language.Span` or `nil`. It defaults to `nil`.

  ## Returns

  A `MAL.Language.Asset`.

  ## Raises

  `ArgumentError` when `name` is not a MAL name.
  `FunctionClauseError` when `name` is not a binary or `steps` is not a list.

  ## Examples

      iex> asset = MAL.Language.asset("Machine", [])
      iex> asset.name
      "Machine"

      iex> step = MAL.Language.attack_step("connect", :or, [])
      iex> hd(MAL.Language.asset("Machine", [step]).steps).name
      "connect"

  """
  @spec asset(String.t(), [AttackStep.t()], keyword()) :: Asset.t()
  def asset(name, steps, opts \\ []) when is_binary(name) and is_list(steps) do
    check_name!(name)

    %Asset{
      name: name,
      steps: steps,
      span: Keyword.get(opts, :span),
      abstract: Keyword.get(opts, :abstract, false),
      parent: Keyword.get(opts, :parent),
      info: Keyword.get(opts, :info, %{}),
      lets: Keyword.get(opts, :lets, [])
    }
  end

  @doc """
  Builds an attack step.

  ## Arguments

  `name` is a binary matching `[A-Za-z0-9_]+`. `kind` is `:or` (`|`),
  `:and` (`&`), `:defense` (`#`), `:existence` (`E`), or `:absence`
  (`!E`). `reaches` is a list of
  `MAL.Language.Reach` in source order. An empty list is a step with no
  targets.

  ## Options

  `:span` is a `MAL.Language.Span` or `nil`. It defaults to `nil`.
  `:tags` is a list of binaries. `:cia` is a binary or `nil`. `:ttc`
  is `nil`, a compiler map, or the bracket text (`"Enabled"`,
  `"Exponential(0.01)"`). Text is parsed into the compiler map.
  `:info` is a map. `:preconditions` is a list of `%{expr, span}`.
  `:append` is a boolean. Defaults are `[]`, `nil`, `%{}`, `[]`, and
  `false`.

  ## Returns

  A `MAL.Language.AttackStep`.

  ## Raises

  `ArgumentError` when `name` is not a MAL name, or when `:ttc` is not
  a compiler value.
  `FunctionClauseError` when `kind` is not an attack-step kind, or when
  `name` or `reaches` has the wrong type.

  ## Examples

      iex> step = MAL.Language.attack_step("compromise", :and, [])
      iex> {step.name, step.kind, step.reaches}
      {"compromise", :and, []}

      iex> reach = MAL.Language.reach("connect")
      iex> hd(MAL.Language.attack_step("s", :or, [reach]).reaches).step
      "connect"

  """
  @spec attack_step(String.t(), AttackStep.kind(), [Reach.t()], keyword()) :: AttackStep.t()
  def attack_step(name, kind, reaches, opts \\ [])
      when is_binary(name) and kind in [:or, :and, :defense, :existence, :absence] and
             is_list(reaches) do
    check_name!(name)
    append = Keyword.get(opts, :append, false)
    preconditions = Keyword.get(opts, :preconditions, [])

    %AttackStep{
      name: name,
      kind: kind,
      reaches: reaches,
      span: Keyword.get(opts, :span),
      tags: Keyword.get(opts, :tags, []),
      cia: Keyword.get(opts, :cia),
      ttc: TTC.parse!(Keyword.get(opts, :ttc)),
      info: Keyword.get(opts, :info, %{}),
      preconditions: preconditions,
      append: append,
      own_reaches: Keyword.get(opts, :own_reaches, reaches),
      own_preconditions: Keyword.get(opts, :own_preconditions, preconditions),
      overrides: Keyword.get(opts, :overrides, reaches != [] and not append),
      inherits: Keyword.get(opts, :inherits)
    }
  end

  @doc """
  Builds a reach from `target`.

  ## Arguments

  `target` is a step name, `role.step`, or a longer reach expression.
  Each name must match `[A-Za-z0-9_]+`.

  ## Options

  `:span` is a `MAL.Language.Span` or `nil`. It defaults to `nil`.

  ## Returns

  A `MAL.Language.Reach`. A local step has `role` `nil`. A hop sets
  both `role` and `step`.

  ## Raises

  `ArgumentError` when `target` is not one reach. `FunctionClauseError`
  when `target` is not a binary.

  ## Examples

      iex> reach = MAL.Language.reach("access")
      iex> {reach.role, reach.step}
      {nil, "access"}

      iex> reach = MAL.Language.reach("storesCreds.access")
      iex> {reach.role, reach.step}
      {"storesCreds", "access"}

      iex> span = %MAL.Language.Span{line: 4, column: 8}
      iex> MAL.Language.reach("access", span: span).span.column
      8

      iex> reach = MAL.Language.reach("a.b.c")
      iex> {reach.role, reach.step, reach.expr}
      {nil, "c", {:dot, {:var, "a"}, {:var, "b"}}}

  """
  @spec reach(String.t(), keyword()) :: Reach.t()
  def reach(target, opts \\ []) when is_binary(target) do
    span = Keyword.get(opts, :span)

    case Expr.reaches(target, span) do
      {:ok, [reach]} ->
        reach

      {:ok, reaches} ->
        raise ArgumentError, "reach target must be one target, got: #{length(reaches)}"

      {:error, message} ->
        raise ArgumentError, message
    end
  end

  @doc """
  Builds an association.

  ## Arguments

  `name` is a binary matching `[A-Za-z0-9_]+`. `left` is the side written
  before `<--`. `right` is the side written after `-->`. Both are
  `MAL.Language.Endpoint` structs.

  ## Options

  `:span` is a `MAL.Language.Span` or `nil`. It defaults to `nil`.

  ## Returns

  A `MAL.Language.Association`.

  ## Raises

  `ArgumentError` when `name` is not a MAL name.
  `FunctionClauseError` when an endpoint is not an `MAL.Language.Endpoint`.

  ## Examples

      iex> left = MAL.Language.endpoint("Machine", "storedOn", MAL.Language.cardinality(0, 1))
      iex> right = MAL.Language.endpoint("Credentials", "storesCreds", MAL.Language.cardinality(0, nil))
      iex> assoc = MAL.Language.association("Storage", left, right)
      iex> {assoc.name, assoc.left.role, assoc.right.role}
      {"Storage", "storedOn", "storesCreds"}

  """
  @spec association(String.t(), Endpoint.t(), Endpoint.t(), keyword()) :: Association.t()
  def association(name, %Endpoint{} = left, %Endpoint{} = right, opts \\ [])
      when is_binary(name) do
    check_name!(name)
    %Association{name: name, left: left, right: right, span: Keyword.get(opts, :span)}
  end

  @doc """
  Builds one association end.

  ## Arguments

  `asset` and `role` are binaries matching `[A-Za-z0-9_]+`. `role` is
  the bracket name on this side. `cardinality` is a
  `MAL.Language.Cardinality`.

  ## Options

  `:span` is a `MAL.Language.Span` or `nil`. It defaults to `nil`.

  ## Returns

  A `MAL.Language.Endpoint`.

  ## Raises

  `ArgumentError` when `asset` or `role` is not a MAL name.
  `FunctionClauseError` when `cardinality` is not a `MAL.Language.Cardinality`.

  ## Examples

      iex> endpoint = MAL.Language.endpoint("Machine", "storedOn", MAL.Language.cardinality(0, 1))
      iex> {endpoint.asset, endpoint.role, endpoint.cardinality.max}
      {"Machine", "storedOn", 1}

      iex> MAL.Language.endpoint("bad-name", "role", MAL.Language.cardinality(0, 1))
      ** (ArgumentError) invalid MAL name: "bad-name"

  """
  @spec endpoint(String.t(), String.t(), Cardinality.t(), keyword()) :: Endpoint.t()
  def endpoint(asset, role, %Cardinality{} = cardinality, opts \\ [])
      when is_binary(asset) and is_binary(role) do
    check_name!(asset)
    check_name!(role)
    %Endpoint{asset: asset, role: role, cardinality: cardinality, span: Keyword.get(opts, :span)}
  end

  @doc """
  Builds a cardinality. `max` is `nil` when the source used `*`.

  ## Arguments

  `min` is a non-negative integer. `max` is a non-negative integer or
  `nil`. `min` greater than `max` is accepted, matching mal-toolbox.

  ## Options

  `:span` is a `MAL.Language.Span` or `nil`.

  ## Returns

  A `MAL.Language.Cardinality`. `*` is stored as `min` `0` and `max` `nil`.

  ## Raises

  `ArgumentError` when `max` is negative. A negative `min` does not match
  and raises `FunctionClauseError`.

  ## Examples

      iex> card = MAL.Language.cardinality(0, nil)
      iex> {card.min, card.max}
      {0, nil}

      iex> MAL.Language.cardinality(0, -1)
      ** (ArgumentError) cardinality max must be a non-negative integer or nil

      iex> card = MAL.Language.cardinality(5, 2)
      iex> {card.min, card.max}
      {5, 2}

      iex> span = %MAL.Language.Span{line: 3, column: 1}
      iex> MAL.Language.cardinality(1, nil, span: span).span.line
      3

  """
  @spec cardinality(non_neg_integer(), non_neg_integer() | nil, keyword()) :: Cardinality.t()
  def cardinality(min, max, opts \\ []) when is_integer(min) and min >= 0 do
    if not (is_nil(max) or (is_integer(max) and max >= 0)) do
      raise ArgumentError, "cardinality max must be a non-negative integer or nil"
    end

    %Cardinality{min: min, max: max, span: Keyword.get(opts, :span)}
  end

  @doc """
  Reads `path` and loads it.

  ## Arguments

  `path` is a filesystem path. A file whose first four bytes are the zip
  local signature is a mal-langspec 1.0.0 archive, whatever the
  extension. A `.mar` path, in any case, that is not a zip is an archive
  error. Any other path is MAL text. The path is stored on every span
  from the file.

  ## Options

  `:max_bytes` defaults to 10_485_760 and caps the file. The size is
  taken from `File.stat/1` before the file is read. A larger file
  returns construct `"limit"` and is not read. `:max_inflated_bytes`
  defaults to 1_048_576 and caps `langspec.json` after inflation.
  `:file` in `opts` is replaced by `path`.

  ## Returns

  `{:ok, language}` when the file is in the subset and validation passes.
  `{:error, errors}` when the file is missing or unreadable (construct
  `"file"`, span `nil`), over the size limit, or rejected by
  `load_string/2`.

  ## Examples

      iex> path = Path.join(System.tmp_dir!(), "mal-doctest-load.mal")
      iex> File.write!(path, ~s(#id: "x"\\n#version: "1.0.0"\\n))
      iex> {:ok, language} = MAL.Language.load(path)
      iex> hd(language.defines).span.file == path
      true

      iex> {:error, [error]} = MAL.Language.load("no-such-language.mal")
      iex> {error.construct, error.span}
      {"file", nil}

      iex> path = Path.join(System.tmp_dir!(), "mal-doctest-limit.mal")
      iex> File.write!(path, "abcd")
      iex> {:error, [error]} = MAL.Language.load(path, max_bytes: 3)
      iex> error.construct
      "limit"

  """
  @spec load(Path.t(), keyword()) :: {:ok, t()} | {:error, [Error.t()]}
  def load(path, opts \\ []) when is_binary(path) do
    max_bytes = Keyword.get(opts, :max_bytes, @max_bytes)

    case File.stat(path) do
      {:ok, %{size: size}} when size > max_bytes ->
        {:error, [limit_error(path, size, max_bytes)]}

      {:ok, _stat} ->
        read_source(path, opts)

      {:error, reason} ->
        {:error, [file_error(path, reason)]}
    end
  end

  defp read_source(path, opts) do
    case File.read(path) do
      {:ok, <<"PK", 3, 4, _rest::binary>>} ->
        Archive.load(path, opts)

      {:ok, _bytes} ->
        if mar?(path) do
          {:error, [archive_error(path)]}
        else
          read_text(path, opts)
        end

      {:error, reason} ->
        {:error, [file_error(path, reason)]}
    end
  end

  defp mar?(path) do
    path |> Path.extname() |> String.downcase() == ".mar"
  end

  defp archive_error(path) do
    %Error{
      construct: "archive",
      message: "archive is not a zip",
      span: %Span{file: path, line: nil, column: nil}
    }
  end

  defp read_text(path, opts) do
    case File.read(path) do
      {:ok, source} -> load_string(source, Keyword.put(opts, :file, path))
      {:error, reason} -> {:error, [file_error(path, reason)]}
    end
  end

  @doc """
  Loads MAL source.

  ## Arguments

  `source` is the file text.

  ## Options

  `:file` is stored on spans and may be `nil`. `:max_bytes` defaults to
  10_485_760. A larger source returns construct `"limit"` and is not parsed.

  ## Returns

  `{:ok, language}` when the text is in the subset and validation passes.
  `{:error, errors}` for syntax, unsupported constructs, validation, or
  the size limit. When the parser reports an error, semantic validation
  is not run.

  ## Examples

      iex> {:ok, language} = MAL.Language.load_string(~s(#id: "x"\\n#version: "1.0.0"\\n))
      iex> MAL.Language.fetch_define(language, "id")
      {:ok, "x"}

      iex> {:error, [error]} = MAL.Language.load_string("!!!\\n")
      iex> error.construct
      "syntax"

      iex> source = ~s(#id: "x"\\n#version: "1.0.0"\\ncategory C { asset A { | s [HardAndCertain] } }\\n)
      iex> {:ok, language} = MAL.Language.load_string(source)
      iex> {:ok, asset} = MAL.Language.fetch_asset(language, "A")
      iex> hd(asset.steps).ttc
      %{"type" => "function", "name" => "HardAndCertain", "arguments" => []}

      iex> {:error, [error]} = MAL.Language.load_string(~s(#id: "x"\\n#version: "1.0.0"\\ninclude "other.mal"\\n))
      iex> error.construct
      "include"

      iex> {:error, [error]} = MAL.Language.load_string("abcd", max_bytes: 3)
      iex> error.construct
      "limit"

      iex> source = ~s(#id: "x"\\n#version: "1.0.0"\\n)
      iex> {:ok, language} = MAL.Language.load_string(source, file: "lang.mal")
      iex> hd(language.defines).span.file
      "lang.mal"

  """
  @spec load_string(String.t(), keyword()) :: {:ok, t()} | {:error, [Error.t()]}
  def load_string(source, opts \\ []) when is_binary(source) do
    max_bytes = Keyword.get(opts, :max_bytes, @max_bytes)

    if byte_size(source) > max_bytes do
      {:error, [limit_error(Keyword.get(opts, :file), byte_size(source), max_bytes)]}
    else
      source |> Parser.parse(opts) |> finish_load(opts)
    end
  end

  defp finish_load({:ok, raw, []}, opts) do
    case Includes.expand(raw, opts) do
      {:ok, raw} ->
        raw.defines
        |> new(raw.categories, raw.associations)
        |> validate()

      {:error, errors} ->
        {:error, errors}
    end
  end

  defp finish_load({:ok, _raw, parse_errors}, _opts), do: {:error, parse_errors}
  defp finish_load({:error, errors}, _opts), do: {:error, errors}

  @doc """
  Checks `language` and returns it unchanged when it has no errors.

  ## Arguments

  `language` is a `t:t/0`. Constructors that omit `:span` are valid input.

  ## Returns

  `{:ok, language}` or `{:error, errors}`. Inheritance is resolved on
  the returned language: an override replaces the parent step and `+>`
  appends reaches. A missing span does not raise.

  ## Examples

      iex> language = MAL.Language.new([], [], [])
      iex> {:error, [error | _]} = MAL.Language.validate(language)
      iex> error.construct
      "define"

  """
  @spec validate(t()) :: {:ok, t()} | {:error, [Error.t()]}
  def validate(%__MODULE__{} = language) do
    with {:ok, language} <- Inheritance.resolve(language) do
      case Validator.validate(language) do
        [] -> {:ok, language}
        errors -> {:error, errors}
      end
    end
  end

  defp file_error(path, reason) do
    formatted = reason |> :file.format_error() |> List.to_string()

    %Error{
      construct: "file",
      message: "could not read #{path}: #{formatted}",
      span: nil
    }
  end

  defp limit_error(path, size, max_bytes) do
    where = if path, do: " #{path}", else: ""

    %Error{
      construct: "limit",
      message: "source#{where} is #{size} bytes, above the #{max_bytes} byte limit",
      span: nil
    }
  end

  defp check_name!(name) do
    if Regex.match?(@name_pattern, name) do
      name
    else
      raise ArgumentError, "invalid MAL name: #{inspect(name)}"
    end
  end

  @doc """
  Returns the defines in source order.

  ## Arguments

  `language` is a `t:t/0`.

  ## Returns

  A list of `MAL.Language.Define`. Repeated `#id` and `#version` both
  appear. `fetch_define/2` returns the later value.

  ## Examples

      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "first"), MAL.Language.define("id", "second")],
      ...>     [],
      ...>     []
      ...>   )
      iex> Enum.map(MAL.Language.defines(language), & &1.value)
      ["first", "second"]

  """
  @spec defines(t()) :: [Define.t()]
  def defines(%__MODULE__{defines: defines}), do: defines

  @doc """
  The effective value of `key`. Later `#id` and `#version` replace earlier ones.

  ## Arguments

  `language` is a `t:t/0`. `key` is a binary such as `"id"`. A non-binary
  raises `FunctionClauseError`.

  ## Returns

  `{:ok, value}` or `:error` when the key is absent.

  ## Examples

      iex> {:ok, language} = MAL.Language.load_string(~s(#id: "x"\\n#version: "1.0.0"\\n))
      iex> MAL.Language.fetch_define(language, "missing")
      :error
      iex> MAL.Language.fetch_define(language, "id")
      {:ok, "x"}

      iex> repeated =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "first"), MAL.Language.define("id", "second")],
      ...>     [],
      ...>     []
      ...>   )
      iex> MAL.Language.fetch_define(repeated, "id")
      {:ok, "second"}

  """
  @spec fetch_define(t(), String.t()) :: {:ok, String.t()} | :error
  def fetch_define(%__MODULE__{defines: defines}, key) when is_binary(key) do
    case last_define(defines, key) do
      nil -> :error
      value -> {:ok, value}
    end
  end

  defp last_define(defines, key) do
    Enum.reduce(defines, nil, fn define, found ->
      if define.key == key, do: define.value, else: found
    end)
  end

  @doc """
  Returns the categories in source order.

  ## Arguments

  `language` is a `t:t/0`.

  ## Returns

  A list of `MAL.Language.Category`.

  ## Examples

      iex> first = MAL.Language.category("System", [])
      iex> second = MAL.Language.category("Network", [])
      iex> language = MAL.Language.new([], [first, second], [])
      iex> Enum.map(MAL.Language.categories(language), & &1.name)
      ["System", "Network"]

  """
  @spec categories(t()) :: [Category.t()]
  def categories(%__MODULE__{categories: categories}), do: categories

  @doc """
  Returns the assets in source order, across categories.

  ## Arguments

  `language` is a `t:t/0`.

  ## Returns

  A list of `MAL.Language.Asset`. A repeated asset name appears once for
  each declaration.
  `fetch_asset/2` returns the first.

  ## Examples

      iex> machine = MAL.Language.asset("Machine", [])
      iex> creds = MAL.Language.asset("Credentials", [])
      iex> language = MAL.Language.new([], [MAL.Language.category("System", [machine, creds])], [])
      iex> Enum.map(MAL.Language.assets(language), & &1.name)
      ["Machine", "Credentials"]

  """
  @spec assets(t()) :: [Asset.t()]
  def assets(%__MODULE__{categories: categories}) do
    Enum.flat_map(categories, & &1.assets)
  end

  @doc """
  Returns the attack steps of `asset`, in source order.

  ## Arguments

  `asset` is a `MAL.Language.Asset`.

  ## Returns

  A list of `MAL.Language.AttackStep`.

  ## Examples

      iex> connect = MAL.Language.attack_step("connect", :or, [])
      iex> compromise = MAL.Language.attack_step("compromise", :or, [])
      iex> asset = MAL.Language.asset("Machine", [connect, compromise])
      iex> Enum.map(MAL.Language.steps(asset), & &1.name)
      ["connect", "compromise"]

  """
  @spec steps(Asset.t()) :: [AttackStep.t()]
  def steps(%Asset{steps: steps}), do: steps

  @doc """
  Returns the associations in source order.

  ## Arguments

  `language` is a `t:t/0`.

  ## Returns

  A list of `MAL.Language.Association`.

  ## Examples

      iex> left = MAL.Language.endpoint("Machine", "storedOn", MAL.Language.cardinality(0, 1))
      iex> right = MAL.Language.endpoint("Credentials", "storesCreds", MAL.Language.cardinality(0, nil))
      iex> storage = MAL.Language.association("Storage", left, right)
      iex> language = MAL.Language.new([], [], [storage])
      iex> Enum.map(MAL.Language.associations(language), & &1.name)
      ["Storage"]

  """
  @spec associations(t()) :: [Association.t()]
  def associations(%__MODULE__{associations: associations}), do: associations

  @doc """
  Finds an asset by its binary name.

  ## Arguments

  `name` is the asset name as a binary. The first asset with that name
  is returned. `project/1` keeps the last asset when the name is repeated.

  ## Returns

  `{:ok, asset}` or `:error`.

  ## Examples

      iex> asset = MAL.Language.asset("Machine", [])
      iex> language = MAL.Language.new([], [MAL.Language.category("System", [asset])], [])
      iex> {:ok, found} = MAL.Language.fetch_asset(language, "Machine")
      iex> found.name
      "Machine"
      iex> MAL.Language.fetch_asset(language, "Missing")
      :error

  """
  @spec fetch_asset(t(), String.t()) :: {:ok, Asset.t()} | :error
  def fetch_asset(%__MODULE__{} = language, name) when is_binary(name) do
    case Enum.find(assets(language), &(&1.name == name)) do
      nil -> :error
      asset -> {:ok, asset}
    end
  end

  @doc """
  Strips spans so a parsed file and a `use MAL.Language` module can be compared.

  ## Returns

  A map with `:defines`, `:categories`, and `:associations`. Order of
  defines, categories, assets, steps, reaches, and associations is the
  source order. Spans are omitted.

  ## Examples

      iex> step = MAL.Language.attack_step("s", :or, [MAL.Language.reach("s")])
      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo")],
      ...>     [MAL.Language.category("C", [MAL.Language.asset("A", [step])])],
      ...>     []
      ...>   )
      iex> MAL.Language.normalize(language)
      %{
        associations: [],
        categories: [
          %{
            name: "C",
            assets: [
              %{
                name: "A",
                steps: [%{name: "s", kind: :or, reaches: [%{role: nil, step: "s"}]}]
              }
            ]
          }
        ],
        defines: [%{key: "id", value: "demo"}]
      }

  """
  @spec normalize(t()) :: map()
  def normalize(%__MODULE__{} = language) do
    %{
      defines: Enum.map(language.defines, &%{key: &1.key, value: &1.value}),
      categories: Enum.map(language.categories, &normalize_category/1),
      associations: Enum.map(language.associations, &normalize_association/1)
    }
  end

  @doc """
  Projects steps and associations into the shape compared with mal-toolbox.

  ## Arguments

  `language` is a `t:t/0` that already passed `validate/1`.

  ## Returns

  A map with `:id`, `:version`, `:assets`, `:variables`, `:abstract`,
  `:parents`, `:info`, and `:associations`. Each step carries its
  compiler type, time-to-compromise, tags, info, `inherits`,
  `overrides`, `requires`, the flattened `:reaches`, and `:children`
  in the compiler's own-children shape. A local reach has `association`
  and `field` set to `nil`. An unresolved role has `asset: nil`. `max`
  is `nil` where the compiler emits `null`. Two assets with the same
  name keep the last one.

  ## Raises

  `ArgumentError` when `#id` or `#version` is missing. Call `validate/1`
  first. This function expects a language that already passed validation.

  ## Examples

      iex> {:ok, language} = MAL.Language.load_string(~s(#id: "x"\\n#version: "1.0.0"\\ncategory C { asset A { | s } }\\n))
      iex> MAL.Language.project(language).id
      "x"

      iex> MAL.Language.project(MAL.Language.new([], [], []))
      ** (ArgumentError) language has no #id define

  """
  @spec project(t()) :: map()
  def project(%__MODULE__{} = language) do
    index = Validator.field_index(language)
    listed = assets(language)
    by_name = Map.new(listed, &{&1.name, &1})

    %{
      id: fetch_define!(language, "id"),
      version: fetch_define!(language, "version"),
      assets:
        Map.new(listed, fn asset ->
          {asset.name, project_steps(index, asset, by_name)}
        end),
      variables:
        Map.new(listed, fn asset ->
          {asset.name, Chain.variables(asset.lets, index, asset.name, by_name)}
        end),
      abstract: Map.new(listed, &{&1.name, &1.abstract}),
      parents: Map.new(listed, &{&1.name, &1.parent}),
      info: Map.new(listed, &{&1.name, &1.info}),
      associations: Enum.map(language.associations, &project_association/1)
    }
  end

  @doc """
  Imports the language DSL and compiles it in `__before_compile__`.

  ## Arguments

  `_opts` is ignored.

  ## Returns

  A quoted block that imports `MAL.Language.DSL` and registers the
  define, category, and association attributes.

  ## Raises

  `CompileError` from `__before_compile__/1` when the declared language
  fails validation. The module then does not define `language/0`.
  The message is `file:line: ` plus each error. A missing span uses the
  caller's file.

  ## Examples

      iex> previous = Code.get_compiler_option(:ignore_module_conflict)
      iex> Code.put_compiler_option(:ignore_module_conflict, true)
      iex> code = ~s(defmodule DocUsing do\\n  use MAL.Language\\n  define id: "demo", version: "1.0.0"\\nend)
      iex> [{mod, _bin}] = Code.compile_string(code)
      iex> result = MAL.Language.fetch_define(mod.language(), "id")
      iex> Code.put_compiler_option(:ignore_module_conflict, previous)
      iex> result
      {:ok, "demo"}

  """
  defmacro __using__(_opts) do
    quote do
      import MAL.Language.DSL
      Module.register_attribute(__MODULE__, :mal_defines, accumulate: true)
      Module.register_attribute(__MODULE__, :mal_categories, accumulate: true)
      Module.register_attribute(__MODULE__, :mal_associations, accumulate: true)
      @before_compile MAL.Language
    end
  end

  @doc false
  defmacro __before_compile__(env) do
    defines = env.module |> Module.get_attribute(:mal_defines) |> Enum.reverse()
    categories = env.module |> Module.get_attribute(:mal_categories) |> Enum.reverse()
    associations = env.module |> Module.get_attribute(:mal_associations) |> Enum.reverse()
    language = assemble(defines, categories, associations)

    case Validator.validate(language) do
      [] ->
        quote do
          @doc "Returns the MAL language declared in this module."
          @spec language() :: MAL.Language.t()
          unquote(language_fun(Macro.escape(language)))
        end

      errors ->
        first = hd(errors)

        raise CompileError,
          file: (first.span && first.span.file) || env.file,
          line: (first.span && first.span.line) || env.line,
          description: Enum.map_join(errors, "\n", &compile_message(env, &1))
    end
  end

  # Built as a tuple so Doctor does not treat the quoted function as
  # part of this module. The caller receives a documented `language/0`.
  defp compile_message(env, error) do
    case error.span do
      %{file: file, line: line} when not is_nil(file) and not is_nil(line) ->
        "#{file}:#{line}: #{error.message}"

      %{line: line} when not is_nil(line) ->
        "#{env.file}:#{line}: #{error.message}"

      _ ->
        error.message
    end
  end

  defp language_fun(body) do
    {:def, [], [{:language, [], []}, [do: body]]}
  end

  defp assemble(defines, categories, associations) do
    new(
      Enum.map(defines, fn {key, value, span} ->
        define(key, value, span: span_struct(span))
      end),
      Enum.map(categories, fn {name, assets, span} ->
        category(name, Enum.map(assets, &assemble_asset/1), span: span_struct(span))
      end),
      Enum.map(associations, fn association ->
        {name, left, right, span} = association

        association(
          name,
          assemble_endpoint(left),
          assemble_endpoint(right),
          span: span_struct(span)
        )
      end)
    )
  end

  defp assemble_asset({name, steps, span}) do
    asset(name, Enum.map(steps, &assemble_step/1), span: span_struct(span))
  end

  defp assemble_step({name, kind, reaches, span, opts}) do
    attack_step(
      name,
      kind,
      Enum.map(reaches, fn {role, step, reach_span} ->
        %Reach{role: role, step: step, span: span_struct(reach_span)}
      end),
      [span: span_struct(span)] ++ opts
    )
  end

  defp assemble_endpoint({asset_name, role, min, max, span}) do
    endpoint(asset_name, role, cardinality(min, max, span: span_struct(span)),
      span: span_struct(span)
    )
  end

  defp span_struct(nil), do: nil

  defp span_struct({file, line}) do
    %Span{file: file, line: line, column: nil}
  end

  defp fetch_define!(language, key) do
    case fetch_define(language, key) do
      {:ok, value} ->
        value

      :error ->
        raise ArgumentError, "language has no ##{key} define"
    end
  end

  defp normalize_category(category) do
    %{name: category.name, assets: Enum.map(category.assets, &normalize_asset/1)}
  end

  defp normalize_asset(asset) do
    %{name: asset.name, steps: Enum.map(asset.steps, &normalize_step/1)}
  end

  defp normalize_step(step) do
    %{
      name: step.name,
      kind: step.kind,
      reaches: Enum.map(step.reaches, &%{role: &1.role, step: &1.step})
    }
  end

  defp normalize_association(association) do
    %{
      name: association.name,
      left: normalize_endpoint(association.left),
      right: normalize_endpoint(association.right)
    }
  end

  defp normalize_endpoint(endpoint) do
    %{
      asset: endpoint.asset,
      role: endpoint.role,
      min: endpoint.cardinality.min,
      max: endpoint.cardinality.max
    }
  end

  defp project_steps(index, asset, assets) do
    Map.new(asset.steps, fn step ->
      reaches = Enum.map(step.own_reaches, &project_reach(index, asset, assets, &1))

      {step.name,
       %{
         type: kind_name(step.kind),
         reaches: reaches,
         children: Chain.children(step, index, asset.name, assets),
         ttc: step.ttc,
         tags: step.tags,
         info: step.info,
         inherits: step.inherits,
         overrides: step.overrides,
         requires: Chain.requires(step, index, asset.name, assets)
       }}
    end)
  end

  defp kind_name(:existence), do: "exist"
  defp kind_name(:absence), do: "notExist"
  defp kind_name(kind), do: Atom.to_string(kind)

  defp project_reach(_index, asset, _assets, %Reach{role: nil, expr: nil, step: target}) do
    %{asset: asset.name, step: target, association: nil, field: nil}
  end

  defp project_reach(index, asset, assets, %Reach{expr: expr, step: target})
       when not is_nil(expr) do
    case Chain.flatten(expr, asset.name, index, assets) do
      {:field, far, association, role} ->
        %{asset: far, step: target, association: association, field: role}

      {:typed, far, type} ->
        %{asset: far, step: target, association: type, field: nil}
    end
  end

  defp project_reach(index, asset, _assets, %Reach{role: role, step: target}) do
    case Validator.lookup(index, asset.name, role) do
      {target_asset, association} ->
        %{asset: target_asset, step: target, association: association.name, field: role}

      nil ->
        %{asset: nil, step: target, association: nil, field: role}
    end
  end

  defp project_association(association) do
    %{
      name: association.name,
      left: project_endpoint(association.left),
      right: project_endpoint(association.right)
    }
  end

  defp project_endpoint(endpoint) do
    %{
      asset: endpoint.asset,
      field: endpoint.role,
      min: endpoint.cardinality.min,
      max: endpoint.cardinality.max
    }
  end
end
