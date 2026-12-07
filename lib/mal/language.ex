defmodule MAL.Language do
  @moduledoc """
  A MAL language: defines, categories, assets, attack steps, and associations.

  Version 0.1.0 loads the subset in `docs/COMPATIBILITY.md`. Names from the
  source text are binaries. `load/1` and `load_string/2` return
  `{:ok, language}` or `{:error, errors}`. A file that uses a deferred
  construct, including the checked-in exampleLang, is an error.

  `use MAL.Language` declares the same structure from Elixir. The
  macro-built language and the parsed source normalize to the same map.
  """

  alias MAL.Language.Asset
  alias MAL.Language.Association
  alias MAL.Language.AttackStep
  alias MAL.Language.Cardinality
  alias MAL.Language.Category
  alias MAL.Language.Define
  alias MAL.Language.Endpoint
  alias MAL.Language.Error
  alias MAL.Language.Parser
  alias MAL.Language.Reach
  alias MAL.Language.Span
  alias MAL.Language.Validator

  defstruct defines: [], categories: [], associations: []

  @type t :: %__MODULE__{
          defines: [Define.t()],
          categories: [Category.t()],
          associations: [Association.t()]
        }

  @doc """
  Builds a language from defines, categories, and associations.

  The lists are kept in the order given. Call `load/1` when the input
  is MAL text; this function does not validate.
  """
  @spec new([Define.t()], [Category.t()], [Association.t()]) :: t()
  def new(defines, categories, associations)
      when is_list(defines) and is_list(categories) and is_list(associations) do
    %__MODULE__{defines: defines, categories: categories, associations: associations}
  end

  @doc """
  Builds a `#key: "value"` define. `key` and `value` are binaries.
  """
  @spec define(String.t(), String.t(), keyword()) :: Define.t()
  def define(key, value, opts \\ []) when is_binary(key) and is_binary(value) do
    %Define{key: key, value: value, span: Keyword.get(opts, :span)}
  end

  @doc """
  Builds a category containing `assets` in source order.
  """
  @spec category(String.t(), [Asset.t()], keyword()) :: Category.t()
  def category(name, assets, opts \\ []) when is_binary(name) and is_list(assets) do
    %Category{name: name, assets: assets, span: Keyword.get(opts, :span)}
  end

  @doc """
  Builds an asset whose attack steps are in source order.
  """
  @spec asset(String.t(), [AttackStep.t()], keyword()) :: Asset.t()
  def asset(name, steps, opts \\ []) when is_binary(name) and is_list(steps) do
    %Asset{name: name, steps: steps, span: Keyword.get(opts, :span)}
  end

  @doc """
  Builds an `:or` or `:and` attack step.
  """
  @spec attack_step(String.t(), :or | :and, [Reach.t()], keyword()) :: AttackStep.t()
  def attack_step(name, kind, reaches, opts \\ [])
      when is_binary(name) and kind in [:or, :and] and is_list(reaches) do
    %AttackStep{name: name, kind: kind, reaches: reaches, span: Keyword.get(opts, :span)}
  end

  @doc """
  Builds a reach from `target`.

  `target` is a step name, or `role.step` for one association hop.
  """
  @spec reach(String.t(), keyword()) :: Reach.t()
  def reach(target, opts \\ []) when is_binary(target) do
    span = Keyword.get(opts, :span)

    case String.split(target, ".", parts: 2) do
      [step] -> %Reach{role: nil, step: step, span: span}
      [role, step] -> %Reach{role: role, step: step, span: span}
    end
  end

  @doc """
  Builds an association. `left` is the side before `<--`.
  """
  @spec association(String.t(), Endpoint.t(), Endpoint.t(), keyword()) :: Association.t()
  def association(name, %Endpoint{} = left, %Endpoint{} = right, opts \\ [])
      when is_binary(name) do
    %Association{name: name, left: left, right: right, span: Keyword.get(opts, :span)}
  end

  @doc """
  Builds one association end.
  """
  @spec endpoint(String.t(), String.t(), Cardinality.t(), keyword()) :: Endpoint.t()
  def endpoint(asset, role, %Cardinality{} = cardinality, opts \\ [])
      when is_binary(asset) and is_binary(role) do
    %Endpoint{asset: asset, role: role, cardinality: cardinality, span: Keyword.get(opts, :span)}
  end

  @doc """
  Builds a cardinality. `max` is `nil` when the source used `*`.
  """
  @spec cardinality(non_neg_integer(), non_neg_integer() | nil, keyword()) :: Cardinality.t()
  def cardinality(min, max, opts \\ []) when is_integer(min) and min >= 0 do
    if not (is_nil(max) or (is_integer(max) and max >= 0)) do
      raise ArgumentError, "cardinality max must be a non-negative integer or nil"
    end

    %Cardinality{min: min, max: max, span: Keyword.get(opts, :span)}
  end

  @doc """
  Reads `path` and loads it. The path is stored on every span.
  """
  @spec load(Path.t()) :: {:ok, t()} | {:error, [Error.t()]}
  def load(path) when is_binary(path) do
    path |> File.read!() |> load_string(file: path)
  end

  @doc """
  Loads MAL source. `:file` is recorded on spans and may be `nil`.
  """
  @spec load_string(String.t(), keyword()) :: {:ok, t()} | {:error, [Error.t()]}
  def load_string(source, opts \\ []) when is_binary(source) do
    case Parser.parse(source, opts) do
      {:ok, raw, parse_errors} ->
        language = new(raw.defines, raw.categories, raw.associations)

        case parse_errors ++ Validator.validate(language) do
          [] -> {:ok, language}
          errors -> {:error, errors}
        end

      {:error, errors} ->
        {:error, errors}
    end
  end

  @doc """
  Defines in source order. Repeated `#id` and `#version` both appear.
  """
  @spec defines(t()) :: [Define.t()]
  def defines(%__MODULE__{defines: defines}), do: defines

  @doc """
  The effective value of `key`. Later `#id` and `#version` replace earlier ones.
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
  Categories in source order.
  """
  @spec categories(t()) :: [Category.t()]
  def categories(%__MODULE__{categories: categories}), do: categories

  @doc """
  Assets in source order, across categories.
  """
  @spec assets(t()) :: [Asset.t()]
  def assets(%__MODULE__{categories: categories}) do
    Enum.flat_map(categories, & &1.assets)
  end

  @doc """
  Attack steps of `asset`, in source order.
  """
  @spec steps(Asset.t()) :: [AttackStep.t()]
  def steps(%Asset{steps: steps}), do: steps

  @doc """
  Associations in source order.
  """
  @spec associations(t()) :: [Association.t()]
  def associations(%__MODULE__{associations: associations}), do: associations

  @doc """
  Finds an asset by its binary name.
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

  Order of defines, categories, assets, steps, reaches, and associations
  is the source order.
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

  Each reach is the target asset, the target step, the association name,
  and the field used in the source. A local reach has `association` and
  `field` set to `nil`. `max` is `nil` where the compiler emits `null`.
  """
  @spec project(t()) :: map()
  def project(%__MODULE__{} = language) do
    index = Validator.field_index(language)

    %{
      id: fetch_define!(language, "id"),
      version: fetch_define!(language, "version"),
      assets:
        Map.new(assets(language), fn asset ->
          {asset.name, project_steps(index, asset)}
        end),
      associations: Enum.map(language.associations, &project_association/1)
    }
  end

  @doc """
  Imports the language DSL and compiles it in `__before_compile__`.

  A module that fails validation raises `CompileError` instead of
  defining `language/0`.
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

  @doc """
  Builds `language/0` from the DSL attributes and validates it.
  """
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

      [first | _] = errors ->
        raise CompileError,
          file: first.span && first.span.file,
          line: (first.span && first.span.line) || env.line,
          description: Enum.map_join(errors, "\n", & &1.message)
    end
  end

  # Built as a tuple so Doctor does not treat the quoted function as
  # part of this module. The caller receives a documented `language/0`.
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

  defp assemble_step({name, kind, reaches, span}) do
    attack_step(
      name,
      kind,
      Enum.map(reaches, fn {role, step, reach_span} ->
        case role do
          nil -> %Reach{role: nil, step: step, span: span_struct(reach_span)}
          role -> %Reach{role: role, step: step, span: span_struct(reach_span)}
        end
      end),
      span: span_struct(span)
    )
  end

  defp assemble_endpoint({asset_name, role, min, max, span}) do
    endpoint(asset_name, role, cardinality(min, max, span: span_struct(span)),
      span: span_struct(span)
    )
  end

  defp span_struct(nil), do: nil

  defp span_struct({file, line}) do
    %Span{file: file, line: line, column: 1}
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

  defp project_steps(index, asset) do
    Map.new(asset.steps, fn step ->
      reaches = Enum.map(step.reaches, &project_reach(index, asset, step, &1))
      {step.name, %{type: Atom.to_string(step.kind), reaches: reaches}}
    end)
  end

  defp project_reach(_index, asset, _step, %Reach{role: nil, step: target}) do
    %{asset: asset.name, step: target, association: nil, field: nil}
  end

  defp project_reach(index, asset, _step, %Reach{role: role, step: target}) do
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
