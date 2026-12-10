defmodule MAL.Model.Decode do
  @moduledoc false

  alias MAL.Model.Asset
  alias MAL.Model.Attacker
  alias MAL.Model.EntryPoint
  alias MAL.Model.Error
  alias MAL.Model.Metadata

  @doc false
  @spec yaml(String.t()) :: {:ok, map()} | {:error, [Error.t()]}
  def yaml(source, opts \\ []) when is_binary(source) and is_list(opts) do
    Application.ensure_all_started(:yamerl)
    max_nodes = Keyword.get(opts, :max_nodes, 1_000_000)

    try do
      case :yamerl_constr.string(source, detailed_constr: true) do
        [] ->
          {:error, [error("syntax", "YAML document is empty")]}

        [doc] ->
          case yaml_node(doc, 0, max_nodes) do
            {:ok, value, _count} -> {:ok, value}
            {:error, errors} -> {:error, errors}
          end

        _ ->
          {:error, [error("syntax", "YAML document must contain one document")]}
      end
    rescue
      exception ->
        {:error, [error("syntax", Exception.message(exception))]}
    catch
      :throw, {:yamerl_exception, errors} ->
        {:error, Enum.map(errors, &yamerl_error/1)}
    end
  end

  @doc false
  @spec json(String.t()) :: {:ok, map()} | {:error, [Error.t()]}
  def json(source) when is_binary(source) do
    case Jason.decode(source) do
      {:ok, map} when is_map(map) -> {:ok, map}
      {:ok, _} -> {:error, [error("syntax", "JSON document must be an object")]}
      {:error, reason} -> {:error, [error("syntax", Jason.DecodeError.message(reason))]}
    end
  end

  @doc false
  @spec model(map()) ::
          {:ok, %{assets: [Asset.t()], attackers: [Attacker.t()], metadata: Metadata.t()}}
          | {:error, [Error.t()]}
  def model(doc) when is_map(doc) do
    with {:ok, assets} <- assets(fetch(doc, "assets")),
         {:ok, attackers} <- attackers(fetch(doc, "attackers")),
         {:ok, metadata} <- metadata(fetch(doc, "metadata")) do
      {:ok, %{assets: assets, attackers: attackers, metadata: metadata}}
    end
  end

  def model(_other), do: {:error, [error("syntax", "model document must be an object")]}

  defp assets(:error), do: {:error, [error("syntax", "model is missing assets")]}

  defp assets(map) when is_map(map) do
    map
    |> Enum.map(fn {id, body} -> asset(id, body) end)
    |> collect()
    |> sort_ids()
  end

  defp assets(_other), do: {:error, [error("syntax", "assets must be an object")]}

  defp asset(id, body) do
    with {:ok, id} <- integer(id, "asset id"),
         {:ok, body} <- object(body, "asset #{id}"),
         {:ok, name} <- text(body, "name", "asset #{id}"),
         {:ok, type} <- text(body, "type", "asset #{id}"),
         {:ok, associations} <- links(Map.get(body, "associated_assets", %{})),
         {:ok, defenses} <- defenses(Map.get(body, "defenses", %{})) do
      {:ok,
       %Asset{id: id, name: name, type: type, associations: associations, defenses: defenses}}
    end
  end

  defp links(map) when is_map(map) do
    map
    |> Enum.map(fn {role, targets} -> link_role(role, targets) end)
    |> collect_pairs()
  end

  defp links(_other), do: {:error, [error("syntax", "associated_assets must be an object")]}

  defp link_role(role, targets) do
    with {:ok, role} <- text_value(role, "association role"),
         {:ok, targets} <- object(targets, "role #{role}"),
         {:ok, links} <- link_list(targets) do
      {:ok, {role, links}}
    end
  end

  defp link_list(targets) do
    targets
    |> Enum.map(fn {id, name} -> link(id, name) end)
    |> collect()
    |> sort_links()
  end

  defp link(id, name) do
    with {:ok, id} <- integer(id, "associated asset id"),
         {:ok, name} <- text_value(name, "associated asset name") do
      {:ok, %{id: id, name: name}}
    end
  end

  defp defenses(map) when is_map(map) do
    map
    |> Enum.map(fn {name, value} -> defense(name, value) end)
    |> collect_pairs()
  end

  defp defenses(_other), do: {:error, [error("syntax", "defenses must be an object")]}

  defp defense(name, value) do
    with {:ok, name} <- text_value(name, "defense name"),
         {:ok, value} <- number(value, "defense #{name}") do
      {:ok, {name, value}}
    end
  end

  defp attackers(:error), do: {:error, [error("syntax", "model is missing attackers")]}

  defp attackers(map) when is_map(map) do
    map
    |> Enum.map(fn {id, body} -> attacker(id, body) end)
    |> collect()
    |> sort_ids()
  end

  defp attackers(_other), do: {:error, [error("syntax", "attackers must be an object")]}

  defp attacker(id, body) do
    with {:ok, id} <- integer(id, "attacker id"),
         {:ok, body} <- object(body, "attacker #{id}"),
         {:ok, name} <- text(body, "name", "attacker #{id}"),
         {:ok, points} <- entry_points(Map.get(body, "entry_points", %{})) do
      {:ok, %Attacker{id: id, name: name, entry_points: points}}
    end
  end

  defp entry_points(map) when is_map(map) do
    map
    |> Enum.map(fn {label, body} -> entry_point(label, body) end)
    |> collect()
    |> sort_points()
  end

  defp entry_points(_other), do: {:error, [error("syntax", "entry_points must be an object")]}

  defp sort_points({:ok, points}), do: {:ok, Enum.sort_by(points, &{&1.asset_id, &1.name})}
  defp sort_points({:error, _} = error), do: error

  defp entry_point(label, body) do
    with {:ok, label} <- text_value(label, "entry point name"),
         {:ok, body} <- object(body, "entry point #{label}"),
         {:ok, asset_id} <- integer(Map.get(body, "asset_id"), "entry point asset_id"),
         {:ok, steps} <- steps(Map.get(body, "attack_steps", [])) do
      {:ok, %EntryPoint{name: label, asset_id: asset_id, steps: steps}}
    end
  end

  defp steps(list) when is_list(list) do
    list
    |> Enum.map(&text_value(&1, "attack step"))
    |> collect()
  end

  defp steps(_other), do: {:error, [error("syntax", "attack_steps must be a list")]}

  defp metadata(:error), do: {:error, [error("syntax", "model is missing metadata")]}

  defp metadata(map) when is_map(map) do
    with {:ok, lang_id} <- text(map, "langID", "metadata"),
         {:ok, lang_version} <- text(map, "langVersion", "metadata"),
         {:ok, name} <- text(map, "name", "metadata") do
      extras = Map.drop(map, ["langID", "langVersion", "name"])
      {:ok, %Metadata{lang_id: lang_id, lang_version: lang_version, name: name, extras: extras}}
    end
  end

  defp metadata(_other), do: {:error, [error("syntax", "metadata must be an object")]}

  defp fetch(map, key) do
    if Map.has_key?(map, key), do: Map.fetch!(map, key), else: fetch_string_key(map, key)
  end

  defp fetch_string_key(map, key) do
    case Enum.find(map, fn {existing, _} -> key(existing) == key end) do
      nil -> :error
      {_existing, value} -> value
    end
  end

  defp object(map, _label) when is_map(map), do: {:ok, stringify(map)}
  defp object(_other, label), do: {:error, [error("syntax", "#{label} must be an object")]}

  defp stringify(map) do
    Map.new(map, fn {k, v} -> {key(k), v} end)
  end

  defp text(map, field, label) do
    case Map.fetch(map, field) do
      {:ok, value} -> text_value(value, "#{label} #{field}")
      :error -> {:error, [error("syntax", "#{label} is missing #{field}")]}
    end
  end

  defp text_value(value, _label) when is_binary(value), do: {:ok, value}
  defp text_value(value, _label) when is_atom(value), do: {:ok, Atom.to_string(value)}

  defp text_value(value, label) when is_list(value) do
    case :unicode.characters_to_binary(value) do
      binary when is_binary(binary) -> {:ok, binary}
      _ -> {:error, [error("syntax", "#{label} must be a string")]}
    end
  end

  defp text_value(_value, label), do: {:error, [error("syntax", "#{label} must be a string")]}

  defp integer(value, _label) when is_integer(value), do: {:ok, value}

  defp integer(value, label) when is_binary(value) do
    case Integer.parse(value) do
      {id, ""} -> {:ok, id}
      _ -> {:error, [error("syntax", "#{label} must be an integer")]}
    end
  end

  defp integer(value, label) when is_list(value) do
    case text_value(value, label) do
      {:ok, binary} -> integer(binary, label)
      {:error, _} = error -> error
    end
  end

  defp integer(_value, label), do: {:error, [error("syntax", "#{label} must be an integer")]}

  defp number(value, _label) when is_float(value), do: {:ok, value}
  defp number(value, _label) when is_integer(value), do: {:ok, value * 1.0}

  defp number(value, label) when is_binary(value) do
    case Float.parse(value) do
      {number, ""} -> {:ok, number}
      _ -> {:error, [error("syntax", "#{label} must be a number")]}
    end
  end

  defp number(_value, label), do: {:error, [error("syntax", "#{label} must be a number")]}

  defp collect(items), do: MAL.Fold.collect(items)

  defp collect_pairs(items) do
    case collect(items) do
      {:ok, pairs} -> {:ok, Map.new(pairs)}
      {:error, _} = error -> error
    end
  end

  defp sort_ids({:ok, items}), do: {:ok, Enum.sort_by(items, & &1.id)}
  defp sort_ids({:error, _} = error), do: error

  defp sort_links({:ok, links}), do: {:ok, Enum.sort_by(links, & &1.id)}
  defp sort_links({:error, _} = error), do: error

  defp yaml_node(_node, count, max) when count > max do
    {:error, [error("limit", "YAML document exceeds #{max} nodes")]}
  end

  defp yaml_node({:yamerl_doc, root}, count, max), do: yaml_node(root, count, max)

  defp yaml_node({:yamerl_map, _, _, _, pairs}, count, max) do
    Enum.reduce_while(pairs, {:ok, %{}, count + 1}, fn {key, value}, {:ok, acc, count} ->
      with {:ok, key, count} <- yaml_node(key, count, max),
           {:ok, value, count} <- yaml_node(value, count, max) do
        {:cont, {:ok, Map.put(acc, key, value), count}}
      else
        {:error, errors} -> {:halt, {:error, errors}}
      end
    end)
  end

  defp yaml_node({:yamerl_seq, _, _, _, items, _length}, count, max) do
    Enum.reduce_while(items, {:ok, [], count + 1}, fn item, {:ok, acc, count} ->
      case yaml_node(item, count, max) do
        {:ok, value, count} -> {:cont, {:ok, [value | acc], count}}
        {:error, errors} -> {:halt, {:error, errors}}
      end
    end)
    |> case do
      {:ok, items, count} -> {:ok, Enum.reverse(items), count}
      {:error, errors} -> {:error, errors}
    end
  end

  defp yaml_node({:yamerl_str, _, _, _, text}, count, _max), do: {:ok, io_text(text), count + 1}
  defp yaml_node({:yamerl_int, _, _, _, value}, count, _max), do: {:ok, value, count + 1}
  defp yaml_node({:yamerl_float, _, _, _, value}, count, _max), do: {:ok, value, count + 1}
  defp yaml_node({:yamerl_bool, _, _, _, value}, count, _max), do: {:ok, value, count + 1}
  defp yaml_node({:yamerl_null, _, _, _}, count, _max), do: {:ok, nil, count + 1}
  defp yaml_node({:yamerl_null, _, _, _, _value}, count, _max), do: {:ok, nil, count + 1}

  defp yamerl_error(reason) do
    {message, line, column} = yamerl_parts(reason)
    error("syntax", "#{message} at line #{line}, column #{column}")
  end

  defp yamerl_parts({:yamerl_parsing_error, _type, message, line, column, _, _, _}) do
    {io_text(message), line, column}
  end

  defp yamerl_parts(other) do
    {inspect(other), 1, 1}
  end

  defp io_text(text) when is_binary(text), do: text

  defp io_text(text) when is_list(text) do
    case :unicode.characters_to_binary(text) do
      binary when is_binary(binary) -> binary
      _ -> List.to_string(text)
    end
  end

  defp key(value) when is_integer(value) or is_binary(value), do: value
  defp key(value) when is_atom(value), do: Atom.to_string(value)

  defp key(value) when is_list(value) do
    case :unicode.characters_to_binary(value) do
      binary when is_binary(binary) -> binary
      _ -> value
    end
  end

  defp error(construct, message) do
    %Error{construct: construct, message: message}
  end
end
