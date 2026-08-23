# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.SignInEnabledChange do
  @moduledoc """
  Refuses a sign-in whose strategy is not enabled for this request.

  The create-backed counterpart of
  `AshAuthentication.Strategy.SignInEnabledPreparation`, for strategies whose
  sign-in action is an upsert because registration is enabled. Ash only allows
  preparations on read and generic actions, so the same question is asked from a
  change.
  """
  use Ash.Resource.Change

  alias Ash.{Changeset, Resource.Change}
  alias AshAuthentication.{Info, Strategy.Enabled, Strategy.SignInEnabledPreparation}

  @doc false
  @impl true
  @spec change(Changeset.t(), keyword, Change.Context.t()) :: Changeset.t()
  def change(changeset, options, context) do
    case Info.find_strategy(changeset, context, options) do
      {:ok, strategy} ->
        if Enabled.enabled?(strategy.sign_in_enabled?, strategy, context) do
          changeset
        else
          Changeset.add_error(changeset, SignInEnabledPreparation.disabled_error(strategy))
        end

      _ ->
        changeset
    end
  end

  @doc false
  @impl true
  def atomic(changeset, options, context), do: {:ok, change(changeset, options, context)}
end
