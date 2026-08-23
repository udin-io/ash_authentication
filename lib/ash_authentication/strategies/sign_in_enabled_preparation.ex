# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.SignInEnabledPreparation do
  @moduledoc """
  Refuses a sign-in whose strategy is not enabled for this request.

  Added to the generated sign-in action only when `sign_in_enabled?` is a
  runtime predicate rather than a boolean — a boolean is decided when the action
  is built, and a disabled one has no action to guard.

  The refusal is an ordinary `AshAuthentication.Errors.AuthenticationFailed`, so
  it looks to the caller exactly like any other failed sign-in and cannot be used
  to work out which factors a tenant permits.
  """
  use Ash.Resource.Preparation

  alias Ash.{Query, Resource.Preparation}
  alias AshAuthentication.{Errors.AuthenticationFailed, Info, Strategy.Enabled}

  @doc false
  @impl true
  @spec prepare(Query.t(), keyword, Preparation.Context.t()) :: Query.t()
  def prepare(query, options, context) do
    case Info.find_strategy(query, context, options) do
      {:ok, strategy} ->
        if Enabled.enabled?(strategy.sign_in_enabled?, strategy, context) do
          query
        else
          Query.add_error(query, disabled_error(strategy))
        end

      _ ->
        query
    end
  end

  @doc false
  @spec disabled_error(struct) :: Exception.t()
  def disabled_error(strategy) do
    AuthenticationFailed.exception(
      strategy: strategy,
      caused_by: %{
        module: __MODULE__,
        strategy: strategy,
        action: :sign_in,
        reason: :unknown_identity,
        message: "Sign in is not enabled for this request"
      }
    )
  end
end
