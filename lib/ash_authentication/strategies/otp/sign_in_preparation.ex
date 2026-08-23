# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.SignInPreparation do
  @moduledoc """
  Prepare a query for OTP sign in.

  This preparation:
  1. Filters the query by the identity field.
  2. After the query, computes the deterministic JTI from the submitted OTP code.
  3. Looks up the stored OTP token by JTI with a SELECT FOR UPDATE lock to prevent
     concurrent requests consuming the same code.
  4. If found and valid, spends it (single-use), generates an auth JWT,
     and returns the user with the token in metadata. Otherwise returns an
     `AuthenticationFailed` error so the audit log records the attempt as a
     failure.

  When the strategy sets `consume_on: :success`, step 4 checks the code but does
  not spend it. The code is spent by an `after_transaction` hook, and only when
  the read as a whole succeeded — so a preparation which runs after this one and
  rejects the request leaves the user holding a code that still works.
  """

  use Ash.Resource.Preparation
  alias Ash.{Query, Resource, Resource.Preparation}

  alias AshAuthentication.{
    Errors.AuthenticationFailed,
    Errors.InvalidToken,
    Info,
    Jwt,
    Strategy.Otp
  }

  alias AshAuthentication.Strategy.Otp.SignInHelpers
  require Ash.Query

  @doc false
  @impl true
  @spec prepare(Query.t(), keyword, Preparation.Context.t()) :: Query.t()
  def prepare(query, _opts, context) do
    strategy = Info.strategy_for_action!(query.resource, query.action.name)

    identity_field = strategy.identity_field
    identity = Query.get_argument(query, identity_field)
    otp_code = Query.get_argument(query, strategy.otp_param_name)

    if is_nil(identity) || is_nil(otp_code) do
      Query.do_filter(query, false)
    else
      query
      |> Query.filter(^ref(identity_field) == ^identity)
      |> Query.after_action(&after_action(&1, &2, strategy, otp_code, context))
      |> maybe_defer_consumption(strategy, context)
    end
  end

  # Only registered for `consume_on: :success`. Runs after every other hook on the
  # read, so anything which fails in between leaves the code unspent.
  defp maybe_defer_consumption(query, strategy, context) do
    case SignInHelpers.consumption_point(strategy) do
      :now ->
        query

      :on_success ->
        Query.after_transaction(query, fn _query, result ->
          consume_pending(result, strategy, Ash.Context.to_opts(context))
        end)
    end
  end

  defp consume_pending({:ok, users}, strategy, context_opts) when is_list(users) do
    token_resource = Info.authentication_tokens_token_resource!(strategy.resource)
    {:ok, Enum.map(users, &spend(&1, strategy, token_resource, context_opts))}
  end

  defp consume_pending(result, _strategy, _context_opts), do: result

  defp spend(user, strategy, token_resource, context_opts) do
    case Map.get(user.__metadata__, :otp_pending_consumption) do
      nil ->
        user

      pending ->
        Ash.transaction(token_resource, fn ->
          SignInHelpers.consume_pending(strategy, token_resource, pending, context_opts)
        end)

        %{user | __metadata__: Map.delete(user.__metadata__, :otp_pending_consumption)}
    end
  end

  defp after_action(_query, [user], strategy, otp_code, context) do
    context_opts = Ash.Context.to_opts(context)
    subject = AshAuthentication.user_to_subject(user)
    normalized_otp = Otp.normalize_otp(strategy, otp_code)
    jti = Otp.compute_deterministic_jti(strategy, subject, normalized_otp)

    token_resource = Info.authentication_tokens_token_resource!(strategy.resource)

    # Read actions are not transactional by default, so wrap the lock + revocation
    # in an explicit transaction to prevent TOCTOU races.
    Ash.transaction(token_resource, fn ->
      verify_and_sign_in(strategy, token_resource, jti, subject, user, context_opts)
    end)
    |> case do
      {:ok, {:ok, _} = result} -> result
      {:ok, {:error, _} = error} -> error
      {:error, _} -> {:error, invalid_otp_error(strategy)}
    end
  end

  defp after_action(_query, _users, strategy, _otp_code, _context) do
    {:error, invalid_otp_error(strategy)}
  end

  defp verify_and_sign_in(strategy, token_resource, jti, subject, user, context_opts) do
    case SignInHelpers.verify_token(strategy, token_resource, jti, subject, context_opts) do
      {:ok, outcome} ->
        {:ok, auth_token, _claims} = Jwt.token_for_user(user, %{}, context_opts)

        user =
          user
          |> Resource.put_metadata(:token, auth_token)
          |> maybe_mark_pending(outcome)

        {:ok, [user]}

      _ ->
        {:error, invalid_otp_error(strategy)}
    end
  end

  defp maybe_mark_pending(user, {:pending, _jti, _subject} = pending),
    do: Resource.put_metadata(user, :otp_pending_consumption, pending)

  defp maybe_mark_pending(user, :consumed), do: user

  defp invalid_otp_error(strategy) do
    AuthenticationFailed.exception(
      strategy: strategy,
      caused_by:
        InvalidToken.exception(
          field: strategy.otp_param_name,
          reason: "Invalid or expired OTP code",
          type: :otp
        )
    )
  end
end
