defmodule MAL.ThreatModel.Cast do
  @moduledoc false

  alias MAL.Threat.Error
  alias MAL.ThreatModel.Assumption
  alias MAL.ThreatModel.Override
  alias MAL.ThreatModel.Schema

  @doc false
  @spec levels(term()) :: {:ok, MapSet.t()} | {:error, String.t()}
  def levels(value) do
    items =
      cond do
        is_integer(value) -> [value]
        is_list(value) -> value
        match?(%MapSet{}, value) -> MapSet.to_list(value)
        true -> :bad
      end

    cond do
      items == :bad ->
        {:error, "levels must be a non-negative integer or a list of them"}

      Enum.all?(items, &(is_integer(&1) and &1 >= 0)) ->
        {:ok, MapSet.new(items)}

      true ->
        {:error, "levels must be non-negative integers"}
    end
  end

  @doc false
  @spec assumption(term()) :: {:ok, Assumption.t()} | {:error, String.t()}
  def assumption(%Assumption{} = assumption), do: {:ok, assumption}

  def assumption(text) when is_binary(text) do
    {:ok, %Assumption{name: text}}
  end

  def assumption(%{"name" => name} = map) when is_binary(name) do
    {:ok,
     %Assumption{
       name: name,
       exclude: List.wrap(Map.get(map, "exclude", [])),
       description: Map.get(map, "description", "")
     }}
  end

  def assumption({text, opts}) when is_binary(text) and is_list(opts) do
    {:ok, %Assumption{name: text, exclude: Keyword.get(opts, :exclude, []) |> List.wrap()}}
  end

  def assumption(_other), do: {:error, "an assumption must be a string or an assumption struct"}

  @doc false
  @spec element_assumption(term()) :: {:ok, Assumption.t()} | {:error, String.t()}
  def element_assumption(%Assumption{} = assumption), do: {:ok, assumption}

  def element_assumption(text) when is_binary(text),
    do: {:error, "element assumptions must be assumption structs"}

  def element_assumption(other), do: assumption(other)

  @doc false
  @spec override(term()) :: {:ok, Override.t()} | {:error, String.t()}
  def override(%Override{} = override), do: {:ok, override}

  def override({sid, opts}) when is_binary(sid) and is_list(opts) do
    {:ok, %Override{threat_id: sid, set: stringify(Map.new(opts))}}
  end

  def override(%{"threat_id" => sid} = map) when is_binary(sid) do
    set = Map.drop(map, ["threat_id", "element", "target", "id"])
    {:ok, %Override{threat_id: sid, set: set}}
  end

  def override(_other), do: {:error, "an override needs a threat id and the fields it sets"}

  @doc false
  @spec apply_options(atom(), map(), [Error.t()]) :: {map(), [Error.t()]}
  def apply_options(kind, input, errors) when is_map(input) or is_list(input) do
    pairs = if is_list(input), do: input, else: Map.to_list(input)

    Enum.reduce(pairs, {%{}, errors}, fn {key, value}, {acc, errors} ->
      name = Schema.canonical_key(key)
      put_option(kind, acc, errors, name, value)
    end)
  end

  defp put_option(_kind, acc, errors, "name", _value), do: {acc, errors}

  defp put_option(_kind, acc, errors, "inScope", value) when is_boolean(value) do
    {Map.put(acc, :in_scope, value), errors}
  end

  defp put_option(_kind, acc, errors, "levels", value) do
    case levels(value) do
      {:ok, set} -> {Map.put(acc, :levels, set), errors}
      {:error, message} -> {acc, [error("element", message) | errors]}
    end
  end

  defp put_option(_kind, acc, errors, "inBoundary", nil), do: {acc, errors}

  defp put_option(_kind, acc, errors, "inBoundary", value) do
    {Map.put(acc, :in_boundary, ref(value)), errors}
  end

  defp put_option(_kind, acc, errors, "sourceFiles", value) when is_list(value) do
    if Enum.all?(value, &is_binary/1) do
      {Map.put(acc, :source_files, value), errors}
    else
      {acc, [error("element", "sourceFiles must be a list of paths") | errors]}
    end
  end

  defp put_option(_kind, acc, errors, "controls", value) when is_map(value) or is_list(value) do
    {controls, errors} = cast_controls(value, errors)
    {Map.put(acc, :controls, controls), errors}
  end

  defp put_option(_kind, acc, errors, "assumptions", value) when is_list(value) do
    {items, errors} =
      Enum.reduce(value, {[], errors}, fn item, {items, errors} ->
        case element_assumption(item) do
          {:ok, assumption} -> {[assumption | items], errors}
          {:error, message} -> {items, [error("element", message) | errors]}
        end
      end)

    {Map.put(acc, :assumptions, Enum.reverse(items)), errors}
  end

  defp put_option(_kind, acc, errors, "overrides", value) when is_list(value) do
    {items, errors} =
      Enum.reduce(value, {[], errors}, fn item, {items, errors} ->
        case override(item) do
          {:ok, item} -> {[item | items], errors}
          {:error, message} -> {items, [error("element", message) | errors]}
        end
      end)

    {Map.put(acc, :overrides, Enum.reverse(items)), errors}
  end

  defp put_option(_kind, acc, errors, "data", value) do
    {Map.put(acc, :data_ids, refs(value)), errors}
  end

  defp put_option(:dataflow, acc, errors, "source", value),
    do: {Map.put(acc, :source_id, ref(value)), errors}

  defp put_option(:dataflow, acc, errors, "sink", value),
    do: {Map.put(acc, :sink_id, ref(value)), errors}

  defp put_option(:dataflow, acc, errors, "responseTo", nil), do: {acc, errors}

  defp put_option(:dataflow, acc, errors, "responseTo", value) do
    {Map.put(acc, :response_to_id, ref(value)), errors}
  end

  defp put_option(:dataflow, acc, errors, "response", nil), do: {acc, errors}

  defp put_option(:dataflow, acc, errors, "response", value) do
    {Map.put(acc, :response_id, ref(value)), errors}
  end

  defp put_option(:dataflow, acc, errors, "isResponse", value) when is_boolean(value) do
    {Map.put(acc, :is_response, value), errors}
  end

  defp put_option(:dataflow, acc, errors, "order", value) when is_integer(value) do
    {Map.put(acc, :order, value), errors}
  end

  defp put_option(kind, acc, errors, name, value) do
    cond do
      Map.has_key?(Schema.defaults(kind), name) ->
        case cast_field(kind, name, value) do
          {:ok, cast} ->
            {Map.update(acc, :attrs, %{name => cast}, &Map.put(&1, name, cast)), errors}

          {:error, message} ->
            {acc, [error("element", message) | errors]}
        end

      Schema.control?(name) ->
        case cast_control(name, value) do
          {:ok, cast} ->
            {Map.update(acc, :controls, %{name => cast}, &Map.put(&1, name, cast)), errors}

          {:error, message} ->
            {acc, [error("element", message) | errors]}
        end

      true ->
        {acc, [error("element", "unknown field #{name} on #{Schema.class_name(kind)}") | errors]}
    end
  end

  @doc false
  @spec data_options(map() | keyword()) :: {map(), [Error.t()]}
  def data_options(input) do
    pairs = if is_list(input), do: input, else: Map.to_list(input)

    Enum.reduce(pairs, {%{}, []}, fn {key, value}, {acc, errors} ->
      put_data(Schema.canonical_key(key), value, acc, errors)
    end)
  end

  defp put_data("name", _value, acc, errors), do: {acc, errors}

  defp put_data("lifetime", value, acc, errors),
    do: cast_data_enum(acc, errors, :lifetime, "Lifetime", value)

  defp put_data("classification", value, acc, errors) do
    cast_data_enum(acc, errors, :classification, "Classification", value)
  end

  defp put_data("credentialsLife", value, acc, errors) do
    cast_data_enum(acc, errors, :credentials_life, "Lifetime", value)
  end

  defp put_data(name, value, acc, errors)
       when name in ~w(description format) and is_binary(value) do
    {Map.put(acc, field_name(name), value), errors}
  end

  defp put_data(name, value, acc, errors)
       when name in ~w(isPII isCredentials isStored isDestEncryptedAtRest isSourceEncryptedAtRest) and
              is_boolean(value) do
    {Map.put(acc, field_name(name), value), errors}
  end

  defp put_data(name, _value, acc, errors) do
    if Schema.data_field?(name) do
      {acc, [error("data", "invalid value for #{name}") | errors]}
    else
      {acc, [error("data", "unknown field #{name} on Data") | errors]}
    end
  end

  defp cast_data_enum(acc, errors, field, enum, value) do
    case Schema.cast_enum(enum, value) do
      {:ok, cast} -> {Map.put(acc, field, cast), errors}
      :error -> {acc, [error("data", "unknown #{enum} value #{inspect(value)}") | errors]}
    end
  end

  defp field_name("description"), do: :description
  defp field_name("format"), do: :format
  defp field_name("isPII"), do: :is_pii
  defp field_name("isCredentials"), do: :is_credentials
  defp field_name("isStored"), do: :is_stored
  defp field_name("isDestEncryptedAtRest"), do: :is_dest_encrypted_at_rest
  defp field_name("isSourceEncryptedAtRest"), do: :is_source_encrypted_at_rest

  defp cast_controls(value, errors) do
    pairs = if is_list(value), do: value, else: Map.to_list(value)

    Enum.reduce(pairs, {%{}, errors}, fn {key, item}, {acc, errors} ->
      put_control(Schema.canonical_key(key), item, acc, errors)
    end)
  end

  defp put_control(name, item, acc, errors) do
    if Schema.control?(name) do
      store_control(name, item, acc, errors)
    else
      {acc, [error("element", "unknown control #{name}") | errors]}
    end
  end

  defp store_control(name, item, acc, errors) do
    case cast_control(name, item) do
      {:ok, cast} -> {Map.put(acc, name, cast), errors}
      {:error, message} -> {acc, [error("element", message) | errors]}
    end
  end

  defp cast_control(name, value) do
    default = Schema.control_default(name)

    cond do
      is_boolean(default) and is_boolean(value) -> {:ok, value}
      is_binary(default) and is_binary(value) -> {:ok, value}
      true -> {:error, "invalid value for control #{name}"}
    end
  end

  defp cast_field(kind, name, value), do: cast_default(Schema.default(kind, name), name, value)

  defp cast_default({:enum, enum, _member}, _name, value) do
    case Schema.cast_enum(enum, value) do
      {:ok, cast} -> {:ok, cast}
      :error -> {:error, "unknown #{enum} value #{inspect(value)}"}
    end
  end

  defp cast_default(default, _name, value) when is_boolean(default) and is_boolean(value),
    do: {:ok, value}

  defp cast_default(default, _name, value) when is_binary(default) and is_binary(value),
    do: {:ok, value}

  defp cast_default(default, _name, value) when is_integer(default) and is_integer(value),
    do: {:ok, value}

  defp cast_default(_default, name, _value), do: {:error, "invalid value for #{name}"}

  defp ref(id) when is_integer(id), do: id
  defp ref({:ref, name}), do: {:ref, name}
  defp ref(name) when is_binary(name), do: {:ref, name}

  defp refs(value) when is_list(value), do: Enum.map(value, &ref/1)
  defp refs(value), do: [ref(value)]

  defp stringify(map) do
    Map.new(map, fn {key, value} -> {to_string(key), value} end)
  end

  defp error(construct, message), do: %Error{construct: construct, message: message}
end
