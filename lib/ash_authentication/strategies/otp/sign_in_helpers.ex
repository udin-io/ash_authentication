# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.SignInHelpers do
  @moduledoc false

  alias AshAuthentication.TokenResource
  alias AshAuthentication.TokenResource.Info, as: TokenInfo
  import AshAuthentication.Utils, only: [maybe_lock: 2]

  @doc """
  Fetch a stored OTP token by JTI while holding a `SELECT FOR UPDATE` row lock.

  Both sign-in paths (the read-backed preparation and the create-backed change)
  use this to serialize concurrent sign-in attempts for the same OTP code. The
  caller is expected to invoke this inside a transaction.
  """
  @spec get_otp_token_locked(module, String.t(), keyword) ::
          {:ok, [Ash.Resource.Record.t()]} | {:error, any}
  def get_otp_token_locked(token_resource, jti, context_opts) do
    with {:ok, domain} <- TokenInfo.token_domain(token_resource),
         {:ok, get_token_action_name} <- TokenInfo.token_get_token_action_name(token_resource) do
      token_resource
      |> Ash.Query.new()
      |> Ash.Query.set_context(%{private: %{ash_authentication?: true}})
      |> maybe_lock(:for_update)
      |> Ash.Query.for_read(
        get_token_action_name,
        %{"jti" => jti, "purpose" => "otp"},
        Keyword.take(
          Keyword.put(context_opts, :domain, domain),
          [:actor, :authorize?, :tenant, :tracer, :domain]
        )
      )
      |> Ash.read()
    end
  end

  @doc """
  Consume an OTP token that has been located via `get_otp_token_locked/3`.

  Returns `:ok` if the token was unrevoked (and has now been revoked), or if
  the strategy is not using single-use tokens. Returns
  `{:error, :already_consumed}` if a revocation record already exists — which
  means another concurrent request won the race after the row lock was released.
  """
  @spec consume_token(struct, module, String.t(), String.t(), keyword) ::
          :ok | {:error, :already_consumed}
  def consume_token(%{single_use_token?: false}, _token_resource, _jti, _subject, _context_opts),
    do: :ok

  def consume_token(_strategy, token_resource, jti, subject, context_opts) do
    if TokenResource.Actions.jti_revoked?(token_resource, jti, context_opts) do
      {:error, :already_consumed}
    else
      TokenResource.Actions.revoke_jti(token_resource, jti, subject, context_opts)
      :ok
    end
  end

  @doc """
  Check that a located OTP token has not already been spent, without spending it.

  Used by `consume_on: :success` strategies, where the code is checked now but
  only retired once the step it belongs to has succeeded. The check still has to
  happen under the row lock taken by `get_otp_token_locked/3` so that a code
  already spent by a concurrent request is rejected here rather than accepted and
  then double-spent.
  """
  @spec check_not_consumed(struct, module, String.t(), keyword) ::
          :ok | {:error, :already_consumed}
  def check_not_consumed(%{single_use_token?: false}, _token_resource, _jti, _context_opts),
    do: :ok

  def check_not_consumed(_strategy, token_resource, jti, context_opts) do
    if TokenResource.Actions.jti_revoked?(token_resource, jti, context_opts) do
      {:error, :already_consumed}
    else
      :ok
    end
  end

  @doc """
  Spend the code now, or check it now and spend it when the step succeeds?

  Returns `:now` for the default `consume_on: :verification` and `:on_success`
  for `consume_on: :success`. A strategy which is not single-use never spends
  anything, so it is always `:now` (which is a no-op).
  """
  @spec consumption_point(struct) :: :now | :on_success
  def consumption_point(%{single_use_token?: false}), do: :now
  def consumption_point(%{consume_on: :success}), do: :on_success
  def consumption_point(_strategy), do: :now

  @doc """
  Check the code, and spend it now or later according to `consume_on`.

  Returns `{:ok, :consumed}` when the code has been spent, or
  `{:ok, {:pending, jti, subject}}` when it has been checked and is waiting on
  the success of the step it belongs to — the caller is responsible for calling
  `consume_pending/4` once that step has succeeded.
  """
  @spec verify_token(struct, module, String.t(), String.t() | nil, keyword) ::
          {:ok, :consumed | {:pending, String.t(), String.t() | nil}}
          | {:error, :already_consumed | :not_found}
  def verify_token(strategy, token_resource, jti, subject, context_opts) do
    case get_otp_token_locked(token_resource, jti, context_opts) do
      {:ok, [_ | _]} -> spend_or_hold(strategy, token_resource, jti, subject, context_opts)
      _ -> {:error, :not_found}
    end
  end

  defp spend_or_hold(strategy, token_resource, jti, subject, context_opts) do
    case consumption_point(strategy) do
      :now ->
        with :ok <- consume_token(strategy, token_resource, jti, subject, context_opts),
             do: {:ok, :consumed}

      :on_success ->
        with :ok <- check_not_consumed(strategy, token_resource, jti, context_opts),
             do: {:ok, {:pending, jti, subject}}
    end
  end

  @doc """
  Spend a code which `verify_token/5` left pending, now that its step has succeeded.
  """
  @spec consume_pending(struct, module, {:pending, String.t(), String.t() | nil}, keyword) ::
          :ok | {:error, :already_consumed}
  def consume_pending(strategy, token_resource, {:pending, jti, subject}, context_opts),
    do: consume_token(strategy, token_resource, jti, subject, context_opts)
end
