defmodule MAL.Simulation.Report do
  @moduledoc """
  The result of `MAL.Simulation.estimate/2`.

  ## Fields

  - `seed`, `trials`, `horizon`, and `policy` are the run that produced the rows.
  - `assumptions` are the sampling assumptions.
  - `model_uncertainty` lists differences from the pinned simulator. It is not
    the Monte Carlo interval.
  - `targets` is one map per requested node, in the requested order.

  A target map holds `compromised`, `infinity`, `censored`, and `viable`
  counts, `probability`, `by_horizon`, and `viable_probability`, Wilson
  intervals, and `conditional_quantiles` and `unconditional_quantiles` at
  0.25, 0.5, 0.75, and 0.9. A conditional quantile is taken on `T <= horizon`.
  An unconditional quantile is `:censored` or `:infinity` when the rank falls
  in that part of the sample.
  """

  @enforce_keys [
    :seed,
    :trials,
    :horizon,
    :policy,
    :assumptions,
    :model_uncertainty,
    :targets
  ]
  defstruct [
    :seed,
    :trials,
    :horizon,
    :policy,
    :assumptions,
    :model_uncertainty,
    :targets
  ]

  @type quantile :: float() | :infinity | :censored

  @type interval :: %{
          method: :wilson,
          level: float(),
          low: float(),
          high: float()
        }

  @type target :: %{
          id: non_neg_integer(),
          asset_id: integer(),
          asset_name: String.t(),
          step: String.t(),
          compromised: non_neg_integer(),
          infinity: non_neg_integer(),
          censored: non_neg_integer(),
          viable: non_neg_integer(),
          probability: float(),
          by_horizon: float(),
          viable_probability: float(),
          probability_interval: interval(),
          by_horizon_interval: interval(),
          conditional_quantiles: %{optional(float()) => quantile()},
          unconditional_quantiles: %{optional(float()) => quantile()}
        }

  @type t :: %__MODULE__{
          seed: integer(),
          trials: pos_integer(),
          horizon: float() | :infinity,
          policy: :parallel,
          assumptions: [String.t()],
          model_uncertainty: [String.t()],
          targets: [target()]
        }
end
