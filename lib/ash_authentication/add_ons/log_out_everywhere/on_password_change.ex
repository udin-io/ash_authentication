# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.AddOn.LogOutEverywhere.OnPasswordChange do
  @moduledoc """
  Logs a user out from everywhere by revoking all stored tokens.

  The change guards itself rather than relying on a `where` condition on the
  change declaration. `AshAuthentication.Strategy.Password.HashPasswordChange`
  writes the hash from a `before_action` hook, so at the moment a `where` is
  evaluated the hashed password field is not yet in the changeset — which meant
  that for every non-atomic password change (a password reset among them) the
  condition was false and no session was ever revoked. By the time the
  `after_action` hook below runs, the hash is there and the question can be
  answered truthfully.
  """
  use Ash.Resource.Change

  alias AshAuthentication.{Info, Strategy}

  @impl true
  def change(changeset, _opts, context) do
    Ash.Changeset.after_action(changeset, fn changeset, result ->
      if password_changed?(changeset) do
        log_out_everywhere(changeset, result, context)
      else
        {:ok, result}
      end
    end)
  end

  @impl true
  def atomic(changeset, opts, context) do
    {:ok, change(changeset, opts, context)}
  end

  defp log_out_everywhere(changeset, result, context) do
    strategy = Info.strategy!(changeset.resource, :log_out_everywhere)

    with :ok <-
           Strategy.action(
             strategy,
             :log_out_everywhere,
             %{user: result},
             Ash.Context.to_opts(context)
           ) do
      {:ok, result}
    end
  end

  # A password change is any change which touches one of the resource's hashed
  # password fields, however it got there: cast, forced from a `before_action`
  # hook, or expressed atomically.
  defp password_changed?(changeset) do
    changeset.resource
    |> hashed_password_fields()
    |> Enum.any?(fn field ->
      Ash.Changeset.changing_attribute?(changeset, field) or
        Keyword.has_key?(changeset.atomics, field)
    end)
  end

  defp hashed_password_fields(resource) do
    resource
    |> Info.authentication_strategies()
    |> Enum.filter(&is_struct(&1, AshAuthentication.Strategy.Password))
    |> Enum.map(& &1.hashed_password_field)
    |> Enum.uniq()
  end
end
