# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.ApplicableStrategiesAction do
  @moduledoc """
  Which of this resource's strategies apply to an identity, right now?

  A login screen that supports more than one factor has to decide what to ask
  for second. Answering it means knowing both whether this identity has a
  password *and* whether this tenant permits one — so applications end up
  reimplementing the strategy list they have just finished declaring.

  Generated on any resource where two or more strategies share an
  `identity_field`, unless `applicable_strategies?` is set to `false`:

  ```elixir
  {:ok, [:password, :sign_in_code]} =
    MyApp.Accounts.applicable_strategies("+201000000000", tenant: workspace_id)

  # an OTP-only tenant, or an account that has never set a password:
  {:ok, [:sign_in_code]} = ...
  ```

  Strategies are returned in the order they are declared.

  ## What makes a strategy applicable

  1. It shares the identity field being asked about.
  2. Its `sign_in_enabled?` says yes for this request — including an
     `AshAuthentication.Check` evaluated with this actor, tenant and context, so
     a tenant which permits only codes never sees `:password` offered.
  3. The account can actually use it. Today that means a password strategy needs
     a stored password hash; a strategy which delivers a code to the identity is
     always usable, because a code can always be sent.

  ## Enumeration

  An identity nobody holds answers with the strategies that *would* apply to it —
  the same answer a fully set-up account gives. A caller therefore cannot tell an
  unknown identity from a known one, which is what stops this being a way to
  enumerate accounts.

  It follows that the answer for an unknown identity is deliberately optimistic,
  and a caller must still be prepared for the strategy it was offered to refuse.
  """
  use Ash.Resource.Actions.Implementation

  alias Ash.{ActionInput, Query}
  alias AshAuthentication.{Info, Strategy.Enabled, Strategy.Password}

  require Ash.Query
  import Ash.Expr

  @doc false
  @impl true
  def run(input, opts, context) do
    identity_field = Keyword.fetch!(opts, :identity_field)
    identity = ActionInput.get_argument(input, identity_field)
    strategies = strategies_for(input.resource, identity_field)

    enabled = Enum.filter(strategies, &Enabled.enabled?(&1.sign_in_enabled?, &1, context))

    case lookup(input.resource, identity_field, identity, strategies, context) do
      {:ok, nil} ->
        # Unknown identity: answer with everything that would apply, so that this
        # cannot be used to tell whether an account exists.
        {:ok, Enum.map(enabled, & &1.name)}

      {:ok, user} ->
        {:ok, enabled |> Enum.filter(&applicable?(&1, user)) |> Enum.map(& &1.name)}

      {:error, error} ->
        {:error, error}
    end
  end

  @doc """
  The strategies on this resource which take the given identity field and can
  yield a session.
  """
  @spec strategies_for(Ash.Resource.t() | map, atom) :: [struct]
  def strategies_for(resource, identity_field) do
    resource
    |> Info.authentication_strategies()
    |> Enum.filter(fn strategy ->
      Map.get(strategy, :identity_field) == identity_field and
        Enabled.statically_enabled?(Map.get(strategy, :sign_in_enabled?, true))
    end)
  end

  defp applicable?(%Password{} = strategy, user),
    do: is_binary(Map.get(user, strategy.hashed_password_field))

  defp applicable?(_strategy, _user), do: true

  # Any of the strategies' lookup actions will do — they all resolve the same
  # identity field on the same resource — so the first one that has one is used
  # rather than adding another read action of our own.
  defp lookup(resource, identity_field, identity, strategies, context) do
    context_opts = Ash.Context.to_opts(context)

    case Enum.find_value(strategies, &Map.get(&1, :lookup_action_name)) do
      nil ->
        {:ok, nil}

      lookup_action_name ->
        resource
        |> Query.new()
        |> Query.set_context(%{private: %{ash_authentication?: true}})
        |> Query.for_read(lookup_action_name, %{identity_field => identity}, context_opts)
        |> Query.filter(^ref(identity_field) == ^identity)
        |> Ash.read_one()
    end
  end
end
