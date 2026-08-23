# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.CompleteRegistrationChange do
  @moduledoc """
  Create the record a two-step registration collected in step one.

  The challenge named by `challenge_id` carries the identity the code was sent
  to and the attributes the signup form collected before it was sent. Neither
  comes from this request: a caller who could supply the identity alongside a
  code it holds could sign in as somebody else, and a caller who could supply the
  attributes could rewrite the profile it agreed to in step one.

  Ordinary `validations` on the action still apply, so "terms must be accepted"
  stays a builtin (`validate argument_equals(:accepted_terms, true)`) rather than
  something the application has to write.
  """
  use Ash.Resource.Change

  alias Ash.{Changeset, Resource, Resource.Change}

  alias AshAuthentication.{
    Errors.InvalidToken,
    Info,
    Jwt,
    Strategy.Otp.ChallengeStore,
    Strategy.Otp.SignInHelpers
  }

  @doc false
  @impl true
  @spec change(Changeset.t(), keyword, Change.Context.t()) :: Changeset.t()
  def change(changeset, opts, context) do
    case Info.find_strategy(changeset, context, opts) do
      {:ok, strategy} -> apply_change(changeset, strategy, context)
      _ -> Changeset.add_error(changeset, "No strategy found for #{changeset.action.name}")
    end
  end

  defp apply_change(changeset, strategy, context) do
    challenge_id = Changeset.get_argument(changeset, :challenge_id)
    code = Changeset.get_argument(changeset, strategy.otp_param_name)
    context_opts = Ash.Context.to_opts(context)

    with {:ok, challenge} <- ChallengeStore.fetch(strategy, challenge_id, context_opts),
         true <- ChallengeStore.code_matches?(strategy, challenge, code, context_opts) do
      changeset
      |> apply_payload(strategy, challenge)
      |> Changeset.after_action(
        &finalise(&1, &2, strategy, challenge_id, challenge, context_opts)
      )
    else
      _ -> add_error(changeset, strategy)
    end
  end

  defp apply_payload(changeset, strategy, challenge) do
    identity = Map.get(challenge, "identity")

    changeset =
      Changeset.force_change_attribute(changeset, strategy.identity_field, identity)

    challenge
    |> Map.get("payload")
    |> Kernel.||(%{})
    |> Enum.reduce(changeset, fn {field, value}, changeset ->
      case field_atom(strategy, field) do
        nil -> changeset
        field -> Changeset.force_change_attribute(changeset, field, value)
      end
    end)
  end

  # Only the fields the strategy declared in `register_action_accept` can come
  # back out of the payload, so a payload which somehow held anything else could
  # not be used to set it.
  defp field_atom(strategy, field) do
    Enum.find(strategy.register_action_accept, &(to_string(&1) == to_string(field)))
  end

  defp finalise(_changeset, record, strategy, challenge_id, challenge, context_opts) do
    token_resource = Info.authentication_tokens_token_resource!(strategy.resource)
    code_jti = Map.get(challenge, "code_jti")
    subject = AshAuthentication.user_to_subject(record)

    case SignInHelpers.verify_token(strategy, token_resource, code_jti, subject, context_opts) do
      {:ok, outcome} ->
        consume(strategy, token_resource, outcome, context_opts)
        ChallengeStore.retire(strategy, challenge_id, challenge, context_opts)

        {:ok, auth_token, _claims} = Jwt.token_for_user(record, %{}, context_opts)
        {:ok, Resource.put_metadata(record, :token, auth_token)}

      _ ->
        {:error, otp_error(strategy)}
    end
  end

  # The record has been written by the time this runs, so `consume_on: :success`
  # and `:verification` reach the same place — the difference between them is
  # whether a *failure* after the check spends the code, and there is nothing
  # after this point that can fail.
  defp consume(strategy, token_resource, {:pending, _jti, _subject} = pending, context_opts),
    do: SignInHelpers.consume_pending(strategy, token_resource, pending, context_opts)

  defp consume(_strategy, _token_resource, :consumed, _context_opts), do: :ok

  defp add_error(changeset, strategy), do: Changeset.add_error(changeset, otp_error(strategy))

  defp otp_error(strategy) do
    InvalidToken.exception(
      field: strategy.otp_param_name,
      reason: "Invalid or expired OTP code",
      type: :otp
    )
  end
end
