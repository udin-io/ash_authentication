# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Transformer.ApplicableStrategies do
  @moduledoc """
  Generates the `applicable_strategies` action.

  Runs after every strategy has been transformed, because the question it
  answers — which strategies share an identity field — is only answerable once
  each strategy has settled its own options.
  """
  use Spark.Dsl.Transformer

  alias Ash.Resource
  alias AshAuthentication.{ApplicableStrategiesAction, Info}
  alias Spark.Dsl.Transformer

  import AshAuthentication.Utils

  @doc false
  @impl true
  @spec after?(module) :: boolean
  def after?(AshAuthentication.Strategy.Custom.Transformer), do: true
  def after?(_), do: false

  @doc false
  @impl true
  @spec before?(module) :: boolean
  def before?(Resource.Transformers.DefaultAccept), do: true
  def before?(_), do: false

  @doc false
  @impl true
  @spec transform(map) :: {:ok, map} | {:error, term}
  def transform(dsl_state) do
    if Info.authentication_applicable_strategies?(dsl_state) do
      dsl_state
      |> shared_identity_fields()
      |> build_actions(dsl_state)
    else
      {:ok, dsl_state}
    end
  end

  # Only a field which two or more strategies agree on is worth asking about: a
  # login screen supporting one factor has nothing to decide.
  defp shared_identity_fields(dsl_state) do
    dsl_state
    |> Info.authentication_strategies()
    |> Enum.map(&Map.get(&1, :identity_field))
    |> Enum.reject(&is_nil/1)
    |> Enum.frequencies()
    |> Enum.filter(fn {_field, count} -> count > 1 end)
    |> Enum.map(&elem(&1, 0))
  end

  defp build_actions([], dsl_state), do: {:ok, dsl_state}

  defp build_actions(fields, dsl_state) do
    base_name = Info.authentication_applicable_strategies_action_name!(dsl_state)

    Enum.reduce_while(fields, {:ok, dsl_state}, fn field, {:ok, dsl_state} ->
      name = action_name(base_name, field, fields)

      case maybe_build_action(dsl_state, name, &build_action(&1, name, field)) do
        {:ok, dsl_state} -> {:cont, {:ok, dsl_state}}
        {:error, reason} -> {:halt, {:error, reason}}
      end
    end)
  end

  defp action_name(base_name, _field, [_only_one]), do: base_name

  # sobelow_skip ["DOS.StringToAtom"]
  defp action_name(base_name, field, _fields), do: String.to_atom("#{base_name}_for_#{field}")

  defp build_action(dsl_state, name, identity_field) do
    identity_attribute = Resource.Info.attribute(dsl_state, identity_field)

    argument =
      Transformer.build_entity!(Resource.Dsl, [:actions, :action], :argument,
        name: identity_field,
        type: identity_attribute.type,
        allow_nil?: false,
        description: "The identity to ask about."
      )

    Transformer.build_entity(Resource.Dsl, [:actions], :action,
      name: name,
      arguments: [argument],
      returns: {:array, :atom},
      run: {ApplicableStrategiesAction, identity_field: identity_field},
      description:
        "Which authentication strategies apply to this #{identity_field}, for this request?"
    )
  end
end
