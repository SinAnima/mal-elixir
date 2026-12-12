defmodule MAL.Model do
  @moduledoc """
  An instance model: assets, associations, defenses, and attackers.

  `load/1` reads the mal-toolbox YAML or JSON shape. `use MAL.Model`
  declares the same structs, and `validate/2` checks them against a
  `MAL.Language`. A model is not analyzed when that check fails.

  Names from the file stay binaries. Asset ids stay integers.

  ## Fields

  - `assets` is a list of `MAL.Model.Asset` in ascending id order after
    `load/1`.
  - `attackers` is a list of `MAL.Model.Attacker` in ascending id order
    after `load/1`.
  - `metadata` is a `MAL.Model.Metadata`.

  ## Example

      iex> meta = MAL.Model.metadata("demo", "1.0.0", "Demo")
      iex> model = MAL.Model.new([], [], meta)
      iex> model.metadata.name
      "Demo"
  """

  alias MAL.Language
  alias MAL.Model.Asset
  alias MAL.Model.Attacker
  alias MAL.Model.Decode
  alias MAL.Model.EntryPoint
  alias MAL.Model.Error
  alias MAL.Model.Metadata
  alias MAL.Model.Validate

  defstruct assets: [], attackers: [], metadata: nil

  @typedoc "An instance model."
  @type t :: %__MODULE__{
          assets: [Asset.t()],
          attackers: [Attacker.t()],
          metadata: Metadata.t()
        }

  @doc """
  Builds a model from assets, attackers, and metadata.

  ## Arguments

  `assets` is a list of `MAL.Model.Asset`. `attackers` is a list of
  `MAL.Model.Attacker`. `metadata` is a `MAL.Model.Metadata`. This
  function does not check the lists against a language. Call
  `validate/2` afterwards.

  ## Returns

  A `t:t/0`.

  ## Examples

      iex> asset = MAL.Model.asset(1, "host", "Application")
      iex> model = MAL.Model.new([asset], [], MAL.Model.metadata("demo", "1.0.0", "Demo"))
      iex> hd(model.assets).name
      "host"

  """
  @spec new([Asset.t()], [Attacker.t()], Metadata.t()) :: t()
  def new(assets, attackers, %Metadata{} = metadata)
      when is_list(assets) and is_list(attackers) do
    %__MODULE__{assets: assets, attackers: attackers, metadata: metadata}
  end

  @doc """
  Builds one asset instance.

  ## Arguments

  `id` is an integer. `name` and `type` are binaries.

  ## Options

  `:associations` maps a role binary to a list of `%{id: integer, name: binary}`.
  `:defenses` maps a defense name to a float. Both default to `%{}`.

  ## Returns

  A `MAL.Model.Asset`.

  ## Examples

      iex> asset = MAL.Model.asset(1, "Program 1", "Application", defenses: %{"notPresent" => 1.0})
      iex> asset.defenses["notPresent"]
      1.0

  """
  @spec asset(integer(), String.t(), String.t(), keyword()) :: Asset.t()
  def asset(id, name, type, opts \\ [])
      when is_integer(id) and is_binary(name) and is_binary(type) do
    %Asset{
      id: id,
      name: name,
      type: type,
      associations: Keyword.get(opts, :associations, %{}),
      defenses: Keyword.get(opts, :defenses, %{})
    }
  end

  @doc """
  Builds an attacker.

  ## Arguments

  `id` is an integer. `name` is a binary. `entry_points` is a list of
  `MAL.Model.EntryPoint`.

  ## Returns

  A `MAL.Model.Attacker`.

  ## Examples

      iex> point = MAL.Model.entry_point("OS App", 0, ["fullAccess"])
      iex> attacker = MAL.Model.attacker(15, "Attacker:15", [point])
      iex> attacker.name
      "Attacker:15"

  """
  @spec attacker(integer(), String.t(), [EntryPoint.t()]) :: Attacker.t()
  def attacker(id, name, entry_points)
      when is_integer(id) and is_binary(name) and is_list(entry_points) do
    %Attacker{id: id, name: name, entry_points: entry_points}
  end

  @doc """
  Builds an entry point.

  ## Arguments

  `name` is the label from the model. `asset_id` is the instance the
  steps belong to. `steps` is a list of attack-step binaries, in order.

  ## Returns

  A `MAL.Model.EntryPoint`.

  ## Examples

      iex> point = MAL.Model.entry_point("Credentials:6", 6, ["attemptCredentialsReuse"])
      iex> point.steps
      ["attemptCredentialsReuse"]

  """
  @spec entry_point(String.t(), integer(), [String.t()]) :: EntryPoint.t()
  def entry_point(name, asset_id, steps)
      when is_binary(name) and is_integer(asset_id) and is_list(steps) do
    %EntryPoint{name: name, asset_id: asset_id, steps: steps}
  end

  @doc """
  Builds model metadata.

  ## Arguments

  `lang_id`, `lang_version`, and `name` are binaries. `extras` is a map
  of the other metadata keys. It defaults to `%{}`.

  ## Returns

  A `MAL.Model.Metadata`.

  ## Examples

      iex> meta = MAL.Model.metadata("demo", "1.0.0", "Demo", %{"info" => "note"})
      iex> {meta.lang_id, meta.extras["info"]}
      {"demo", "note"}

  """
  @spec metadata(String.t(), String.t(), String.t(), map()) :: Metadata.t()
  def metadata(lang_id, lang_version, name, extras \\ %{})
      when is_binary(lang_id) and is_binary(lang_version) and is_binary(name) and is_map(extras) do
    %Metadata{lang_id: lang_id, lang_version: lang_version, name: name, extras: extras}
  end

  @doc """
  Reads a model file.

  ## Arguments

  `path` is a `.yml`, `.yaml`, or `.json` file in the mal-toolbox shape.
  Integer ids may be written as strings in JSON. They are stored as
  integers. A missing `attackers` object is an empty list.

  ## Returns

  `{:ok, model}` when the file has the expected shape.
  `{:error, errors}` when the file is missing or the document is not
  that shape. This function does not check the model against a language.
  Call `validate/2` for that.

  ## Examples

      iex> source = ~s({"metadata":{"langID":"demo","langVersion":"1.0.0","name":"Demo"},"assets":{},"attackers":{}})
      iex> path = Path.join(System.tmp_dir!(), "mal-model-doc.json")
      iex> File.write!(path, source)
      iex> {:ok, model} = MAL.Model.load(path)
      iex> File.rm!(path)
      iex> model.metadata.lang_id
      "demo"

  """
  @spec load(String.t(), keyword()) :: {:ok, t()} | {:error, [Error.t()]}
  def load(path, opts \\ []) when is_binary(path) and is_list(opts) do
    max_bytes = Keyword.get(opts, :max_bytes, 10_485_760)

    with :ok <- within_bytes(path, max_bytes),
         {:ok, source} <- read(path),
         {:ok, doc} <- decode_path(path, source, opts) do
      assemble(doc)
    end
  end

  @doc """
  Reads a model from a YAML or JSON string.

  ## Arguments

  `source` is the document. `format` is `:yaml` or `:json`.

  ## Returns

  `{:ok, model}` or `{:error, errors}`. The model is not checked against
  a language.

  ## Examples

      iex> source = "metadata:\\n  langID: demo\\n  langVersion: \\"1.0.0\\"\\n  name: Demo\\nassets: {}\\nattackers: {}\\n"
      iex> {:ok, model} = MAL.Model.load_string(source, :yaml)
      iex> model.metadata.name
      "Demo"

      iex> {:ok, model} = MAL.Model.load_string(~s({"metadata":{"langID":"demo","langVersion":"1.0.0","name":"Demo"},"assets":{},"attackers":{}}), :json)
      iex> model.metadata.lang_version
      "1.0.0"

      iex> {:error, [error]} = MAL.Model.load_string("a: [1, 2\\n", :yaml)
      iex> error.construct
      "syntax"

  """
  @spec load_string(String.t(), :yaml | :json, keyword()) :: {:ok, t()} | {:error, [Error.t()]}
  def load_string(source, format, opts \\ [])
      when is_binary(source) and format in [:yaml, :json] and is_list(opts) do
    with {:ok, doc} <- decode_format(source, format, opts) do
      assemble(doc)
    end
  end

  @doc """
  Checks a model against a language.

  ## Arguments

  `model` is a `t:t/0`. `language` is a `MAL.Language`. Each asset type
  must exist and must not be abstract. Each association role must be a
  far field of that type, the other end must be the opposite asset or
  one of its subtypes, and the number of links must sit inside the far
  cardinality. A link requires the inverse role back to the same asset.
  Defense names must be defense steps. Entry points must name an asset
  and steps that exist on its type. `langID` and `langVersion` must
  match the language defines when those defines are present.

  ## Returns

  `{:ok, model}` or `{:error, errors}`. Errors name the asset id.
  Entry-point errors also name the step.

  ## Examples

      iex> step = MAL.Language.attack_step("connect", :or, [])
      iex> asset = MAL.Language.asset("Machine", [step])
      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [MAL.Language.category("System", [asset])],
      ...>     []
      ...>   )
      iex> model =
      ...>   MAL.Model.new(
      ...>     [MAL.Model.asset(1, "host", "Machine")],
      ...>     [],
      ...>     MAL.Model.metadata("demo", "1.0.0", "Demo")
      ...>   )
      iex> {:ok, validated} = MAL.Model.validate(model, language)
      iex> hd(validated.assets).type
      "Machine"

      iex> language =
      ...>   MAL.Language.new(
      ...>     [MAL.Language.define("id", "demo"), MAL.Language.define("version", "1.0.0")],
      ...>     [],
      ...>     []
      ...>   )
      iex> model = MAL.Model.new([MAL.Model.asset(4, "x", "Missing")], [], MAL.Model.metadata("demo", "1.0.0", "Demo"))
      iex> {:error, [error]} = MAL.Model.validate(model, language)
      iex> {error.construct, error.asset_id}
      {"asset", 4}

  """
  @spec validate(t(), Language.t()) :: {:ok, t()} | {:error, [Error.t()]}
  def validate(%__MODULE__{} = model, %Language{} = language) do
    Validate.validate(model, language)
  end

  @doc """
  Finds an asset by id.

  ## Returns

  `{:ok, asset}` or `:error`.

  ## Examples

      iex> asset = MAL.Model.asset(1, "host", "Application")
      iex> model = MAL.Model.new([asset], [], MAL.Model.metadata("demo", "1.0.0", "Demo"))
      iex> {:ok, found} = MAL.Model.fetch_asset(model, 1)
      iex> found.name
      "host"
      iex> MAL.Model.fetch_asset(model, 9)
      :error

  """
  @spec fetch_asset(t(), integer()) :: {:ok, Asset.t()} | :error
  def fetch_asset(%__MODULE__{assets: assets}, id) when is_integer(id) do
    case Enum.find(assets, &(&1.id == id)) do
      nil -> :error
      asset -> {:ok, asset}
    end
  end

  @doc """
  Finds an attacker by id.

  ## Returns

  `{:ok, attacker}` or `:error`.

  ## Examples

      iex> attacker = MAL.Model.attacker(15, "Attacker:15", [])
      iex> model = MAL.Model.new([], [attacker], MAL.Model.metadata("demo", "1.0.0", "Demo"))
      iex> {:ok, found} = MAL.Model.fetch_attacker(model, 15)
      iex> found.name
      "Attacker:15"

  """
  @spec fetch_attacker(t(), integer()) :: {:ok, Attacker.t()} | :error
  def fetch_attacker(%__MODULE__{attackers: attackers}, id) when is_integer(id) do
    case Enum.find(attackers, &(&1.id == id)) do
      nil -> :error
      attacker -> {:ok, attacker}
    end
  end

  defmacro __using__(opts) do
    language = Keyword.fetch!(opts, :language)

    quote do
      import MAL.Model.DSL
      @mal_model_language unquote(language)
      Module.register_attribute(__MODULE__, :mal_model_assets, accumulate: true)
      Module.register_attribute(__MODULE__, :mal_model_attackers, accumulate: true)
      @before_compile MAL.Model
    end
  end

  @doc false
  defmacro __before_compile__(env) do
    language_mod = Module.get_attribute(env.module, :mal_model_language)
    meta = Module.get_attribute(env.module, :mal_model_meta)

    assets =
      env.module
      |> Module.get_attribute(:mal_model_assets)
      |> Enum.reverse()
      |> Enum.map(&assemble_asset/1)

    attackers =
      env.module
      |> Module.get_attribute(:mal_model_attackers)
      |> Enum.reverse()
      |> Enum.map(&assemble_attacker/1)

    model = build_declared(meta, assets, attackers, env)
    language = language_mod.language()

    case Validate.validate(model, language) do
      {:ok, model} ->
        quote do
          require unquote(language_mod)

          @doc "Returns the instance model declared in this module."
          @spec model() :: MAL.Model.t()
          unquote(model_fun(Macro.escape(model)))
        end

      {:error, errors} ->
        raise CompileError,
          file: env.file,
          line: env.line,
          description: Enum.map_join(errors, "\n", & &1.message)
    end
  end

  defp build_declared(nil, _assets, _attackers, env) do
    raise CompileError,
      file: env.file,
      line: env.line,
      description: "a model needs metadata lang_id, lang_version, and name"
  end

  defp build_declared({lang_id, lang_version, name}, assets, attackers, _env) do
    new(assets, attackers, metadata(lang_id, lang_version, name))
  end

  defp assemble_asset({id, name, type, links, defenses}) do
    associations =
      links
      |> Enum.group_by(&elem(&1, 0), fn {_role, link_id, link_name} ->
        %{id: link_id, name: link_name}
      end)
      |> Map.new(fn {role, grouped} -> {role, Enum.sort_by(grouped, & &1.id)} end)

    asset(id, name, type, associations: associations, defenses: Map.new(defenses))
  end

  defp assemble_attacker({id, name, points}) do
    entry_points =
      Enum.map(points, fn {label, asset_id, steps} -> entry_point(label, asset_id, steps) end)

    attacker(id, name, entry_points)
  end

  defp model_fun(body) do
    {:def, [], [{:model, [], []}, [do: body]]}
  end

  defp assemble(doc) do
    case Decode.model(doc) do
      {:ok, parts} ->
        {:ok, new(parts.assets, parts.attackers, parts.metadata)}

      {:error, errors} ->
        {:error, errors}
    end
  end

  defp read(path) do
    case File.read(path) do
      {:ok, source} ->
        {:ok, source}

      {:error, reason} ->
        {:error, [syntax("file", "could not read #{path}: #{:file.format_error(reason)}")]}
    end
  end

  defp decode_path(path, source, opts) do
    case Path.extname(path) do
      ".json" -> Decode.json(source)
      ext when ext in [".yml", ".yaml"] -> Decode.yaml(source, opts)
      ext -> {:error, [syntax("syntax", "unsupported model extension #{ext}")]}
    end
  end

  defp decode_format(source, :yaml, opts), do: Decode.yaml(source, opts)
  defp decode_format(source, :json, _opts), do: Decode.json(source)

  defp within_bytes(path, max_bytes) do
    case File.stat(path) do
      {:ok, %{size: size}} when size > max_bytes ->
        {:error,
         [syntax("limit", "source #{path} is #{size} bytes, above the #{max_bytes} byte limit")]}

      {:ok, _stat} ->
        :ok

      {:error, reason} ->
        {:error, [syntax("file", "could not read #{path}: #{:file.format_error(reason)}")]}
    end
  end

  defp syntax(construct, message), do: %Error{construct: construct, message: message}
end
