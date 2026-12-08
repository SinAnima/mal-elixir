defmodule MAL.CompilerProjection do
  @moduledoc """
  Reads a mal-toolbox JSON compile into the same shape as `MAL.Language.project/1`.
  """

  @doc """
  Projects compiler JSON. Reaches and associations are sorted.
  """
  @spec project(map()) :: map()
  def project(json) when is_map(json) do
    assets =
      json
      |> Map.delete("metadata")
      |> Map.new(fn {name, asset} ->
        steps =
          asset
          |> Map.get("attack_steps", %{})
          |> Map.new(fn {step, data} ->
            {step, %{type: data["type"], reaches: sort_reaches(children(data["own_children"]))}}
          end)

        {name, steps}
      end)

    %{
      id: json["metadata"]["id"],
      version: to_string(json["metadata"]["version"]),
      assets: assets,
      associations: json |> associations() |> Enum.sort_by(& &1.name)
    }
  end

  @doc """
  Sorts a `MAL.Language.project/1` result the same way as `project/1`.
  """
  @spec sort(map()) :: map()
  def sort(projected) do
    assets =
      Map.new(projected.assets, fn {name, steps} ->
        steps =
          Map.new(steps, fn {step, data} ->
            {step, %{data | reaches: sort_reaches(data.reaches)}}
          end)

        {name, steps}
      end)

    %{projected | assets: assets, associations: Enum.sort_by(projected.associations, & &1.name)}
  end

  @doc """
  Every step and association in `ours` agrees with `theirs`.

  `theirs` may contain extra steps. That is how the derived exampleLang
  subset is checked against the full compiler output.
  """
  @spec overlaps?(map(), map()) :: boolean()
  def overlaps?(ours, theirs) do
    steps_overlap?(ours, theirs) and associations_overlap?(ours, theirs)
  end

  defp steps_overlap?(ours, theirs) do
    Enum.all?(ours.assets, fn {asset, steps} ->
      steps_agree?(steps, theirs.assets[asset])
    end)
  end

  defp steps_agree?(_steps, nil), do: false

  defp steps_agree?(steps, compiler_steps) do
    Enum.all?(steps, fn {name, step} ->
      step_agrees?(step, compiler_steps[name])
    end)
  end

  defp step_agrees?(_step, nil), do: false

  defp step_agrees?(step, compiler) do
    compiler.type == step.type and compiler.reaches == step.reaches
  end

  defp associations_overlap?(ours, theirs) do
    Enum.all?(ours.associations, fn association ->
      Enum.any?(theirs.associations, &(&1 == association))
    end)
  end

  defp associations(json) do
    json
    |> Map.delete("metadata")
    |> Enum.flat_map(fn {_name, asset} ->
      asset |> Map.get("associations", %{}) |> Map.values()
    end)
    |> Enum.uniq_by(& &1["name"])
    |> Enum.map(fn association ->
      %{
        name: association["name"],
        left: endpoint(association["left"]),
        right: endpoint(association["right"])
      }
    end)
  end

  defp endpoint(side) do
    %{asset: side["asset"], field: side["fieldname"], min: side["min"], max: side["max"]}
  end

  defp children(nil), do: []

  defp children(map) do
    Enum.flat_map(map, fn {key, hops} ->
      [asset, step] = String.split(key, ":", parts: 2)

      Enum.map(List.wrap(hops), fn
        nil ->
          %{asset: asset, step: step, association: nil, field: nil}

        hop ->
          [{name, meta}] = hop |> Map.delete("type") |> Map.to_list()
          %{asset: asset, step: step, association: name, field: meta["fieldname"]}
      end)
    end)
  end

  defp sort_reaches(reaches) do
    Enum.sort_by(reaches, &{&1.asset, &1.step, &1.association || "", &1.field || ""})
  end
end
