# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.ResendAction do
  @moduledoc """
  Issue a fresh code for a challenge that has already been made.

  `single_use_token?` retires a code when it is *spent*. The expectation an
  auditor has — and the one most people assume they already have — is that
  issuing a new code retires the previous one immediately, so that two live codes
  never exist for one identity at once. That cannot be done from the code alone,
  because nothing knows which codes are outstanding for an identity; it is what
  the challenge store is for.

      {:ok, challenge} = MyApp.Accounts.resend_sign_in_code(%{challenge_id: old.id})
      # the previous code no longer verifies

  The new challenge carries the previous one's payload, so a two-step
  registration survives a resend without the user retyping their profile.

  Issuance limits apply here exactly as they do to a first request — a resend
  button is otherwise a way around them.
  """
  use Ash.Resource.Actions.Implementation

  alias Ash.ActionInput

  alias AshAuthentication.{
    Errors.AuthenticationFailed,
    Errors.InvalidToken,
    Info,
    Strategy.Otp.ChallengeStore,
    Strategy.Otp.IssuanceLimits,
    Strategy.Otp.Request
  }

  @doc false
  @impl true
  def run(input, _opts, context) do
    strategy = Info.strategy_for_action!(input.resource, input.action.name)
    challenge_id = ActionInput.get_argument(input, :challenge_id)
    context_opts = Ash.Context.to_opts(context)

    with {:ok, challenge} <- fetch(strategy, challenge_id, context_opts),
         identity = Map.get(challenge, "identity"),
         :ok <- limits(strategy, identity, context, context_opts) do
      Request.issue(
        strategy,
        nil,
        identity,
        identity,
        Map.get(challenge, "payload") || %{},
        context_opts,
        context
      )
    end
  end

  defp fetch(strategy, challenge_id, context_opts) do
    case ChallengeStore.fetch(strategy, challenge_id, context_opts) do
      {:ok, challenge} -> {:ok, challenge}
      :error -> {:error, unknown_challenge(strategy)}
    end
  end

  defp limits(strategy, identity, context, context_opts) do
    address = ChallengeStore.client_address(context)

    case IssuanceLimits.check(strategy, identity, address, context_opts) do
      :ok -> :ok
      {:error, _} -> {:error, unknown_challenge(strategy)}
    end
  end

  # A resend for a challenge that has expired, been spent, been superseded or
  # never existed all answer the same way, so the action cannot be used to find
  # out which challenge ids are live.
  defp unknown_challenge(strategy) do
    AuthenticationFailed.exception(
      strategy: strategy,
      caused_by:
        InvalidToken.exception(
          field: :challenge_id,
          reason: "Invalid or expired challenge",
          type: :otp
        )
    )
  end
end
