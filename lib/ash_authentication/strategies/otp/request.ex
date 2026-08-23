# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.Request do
  @moduledoc """
  Implementation of the OTP request action.

  Looks up the user via the configured `lookup_action_name`, generates an OTP
  code, stores an internal JWT keyed by a deterministic JTI, and dispatches the
  code via the configured sender. Always returns `:ok` so user enumeration is
  not possible from the response. The audit-log status override is set so that
  failed lookups (and senders) are recorded as `:failure`.
  """
  use Ash.Resource.Actions.Implementation
  alias Ash.{ActionInput, Query}

  alias AshAuthentication.{
    AddOn.AuditLog.Auditor,
    Errors.AuthenticationFailed,
    Errors.SenderFailed,
    Info,
    Strategy.Otp,
    Strategy.Otp.ChallengeStore,
    Strategy.Otp.IssuanceLimits
  }

  require Ash.Query
  import Ash.Expr

  @doc false
  @impl true
  def run(input, _opts, context) do
    strategy = Info.strategy_for_action!(input.resource, input.action.name)
    identity = ActionInput.get_argument(input, strategy.identity_field)
    context_opts = Ash.Context.to_opts(context)

    case IssuanceLimits.check(
           strategy,
           to_string(identity),
           ChallengeStore.client_address(context),
           context_opts
         ) do
      :ok ->
        lookup_and_deliver(input, strategy, identity, context_opts, context)

      {:error, reason} ->
        Auditor.record_status_override(input, :failure)
        {:error, issuance_limit_error(strategy, reason)}
    end
  end

  defp lookup_and_deliver(input, strategy, identity, context_opts, context) do
    input.resource
    |> Query.new()
    |> Query.set_context(%{private: %{ash_authentication?: true}})
    |> Query.for_read(
      strategy.lookup_action_name,
      %{strategy.identity_field => identity},
      context_opts
    )
    |> Query.filter(^ref(strategy.identity_field) == ^identity)
    |> Ash.read_one()
    |> case do
      {:error, error} ->
        {:error, error}

      {:ok, nil} ->
        handle_unknown_identity(input, strategy, identity, context_opts, context)

      {:ok, user} ->
        handle_known_user(input, strategy, user, context_opts, context)
    end
  end

  @doc """
  Issue a code, record its challenge, and deliver it.

  Shared with the resend action, which is the same thing done again for an
  identity a challenge already names.
  """
  @spec issue(Otp.t(), ActionInput.t() | nil, term, term, map, keyword, map, boolean) ::
          :ok | {:ok, Otp.Challenge.t()} | {:error, any}
  def issue(
        strategy,
        input,
        recipient,
        identity,
        payload,
        context_opts,
        context,
        deliver? \\ true
      ) do
    otp_code = generate_code(strategy)
    identity = to_string(identity)

    if ChallengeStore.active?(strategy) and strategy.invalidate_previous_on_resend? do
      ChallengeStore.retire_all_for_identity(strategy, identity, context_opts)
    end

    with {:ok, code_jti} <- mint(strategy, recipient, identity, otp_code, context_opts, context),
         {:ok, challenge} <-
           maybe_record_challenge(strategy, identity, code_jti, payload, context_opts, context),
         :ok <- maybe_deliver(deliver?, input, strategy, recipient, otp_code, context) do
      if challenge, do: {:ok, challenge}, else: :ok
    else
      {:error, _} = error ->
        record_failure(input)
        error

      _ ->
        record_failure(input)
        :ok
    end
  end

  # A challenge issued for an identity nobody holds is recorded but never sent,
  # so that the response looks the same either way.
  defp maybe_deliver(false, _input, _strategy, _recipient, _otp_code, _context), do: :ok

  defp maybe_deliver(true, input, strategy, recipient, otp_code, context),
    do: deliver(input, strategy, recipient, otp_code, context)

  defp record_failure(nil), do: :ok
  defp record_failure(input), do: Auditor.record_status_override(input, :failure)

  # The code row is keyed on the identity whenever the strategy keeps challenges,
  # because a challenge is completed by naming the identity it was issued to
  # rather than a user which may not exist yet.
  defp mint(strategy, recipient, identity, otp_code, context_opts, context) do
    if strategy.registration_enabled? or ChallengeStore.active?(strategy) do
      Otp.generate_otp_token_for_identity(strategy, identity, otp_code, context_opts, context)
      |> with_jti(
        Otp.compute_deterministic_jti_for_identity(
          strategy,
          identity,
          Otp.normalize_otp(strategy, otp_code),
          Keyword.get(context_opts, :tenant)
        )
      )
    else
      Otp.generate_otp_token_for(strategy, recipient, otp_code, context_opts, context)
      |> with_jti(
        Otp.compute_deterministic_jti(
          strategy,
          AshAuthentication.user_to_subject(recipient),
          Otp.normalize_otp(strategy, otp_code)
        )
      )
    end
  end

  defp with_jti({:ok, _token}, jti), do: {:ok, jti}
  defp with_jti(other, _jti), do: other

  defp maybe_record_challenge(strategy, identity, code_jti, payload, context_opts, context) do
    if ChallengeStore.active?(strategy) do
      ChallengeStore.issue(
        strategy,
        [
          identity: identity,
          code_jti: code_jti,
          payload: payload,
          client_address: ChallengeStore.client_address(context)
        ],
        context_opts,
        context
      )
    else
      {:ok, nil}
    end
  end

  defp issuance_limit_error(strategy, {dimension, limit, window_seconds}) do
    AuthenticationFailed.exception(
      strategy: strategy,
      caused_by: %{
        module: __MODULE__,
        strategy: strategy,
        action: :request,
        reason: :unknown_identity,
        message:
          "Issuance limit of #{limit} per #{window_seconds} seconds reached for #{dimension}"
      }
    )
  end

  defp handle_known_user(input, strategy, user, context_opts, context) do
    identity = Map.get(user, strategy.identity_field)
    issue(strategy, input, user, identity, payload(input, strategy), context_opts, context)
  end

  defp handle_unknown_identity(
         input,
         %{registration_enabled?: true} = strategy,
         identity,
         context_opts,
         context
       )
       when not is_nil(identity) do
    issue(
      strategy,
      input,
      to_string(identity),
      identity,
      payload(input, strategy),
      context_opts,
      context
    )
  end

  defp handle_unknown_identity(input, _strategy, _identity, _context_opts, _context) do
    Auditor.record_status_override(input, :failure)
    :ok
  end

  # The attributes a two-step signup collected before the code was sent. Held
  # with the challenge so that an abandoned signup leaves no row behind.
  defp payload(_input, %{defer_registration_attributes?: false}), do: %{}

  defp payload(input, strategy) do
    strategy.register_action_accept
    |> Enum.reduce(%{}, fn field, payload ->
      case ActionInput.fetch_argument(input, field) do
        {:ok, nil} -> payload
        {:ok, value} -> Map.put(payload, field, value)
        :error -> payload
      end
    end)
  end

  defp deliver(input, strategy, recipient, otp_code, context) do
    {sender, send_opts} = strategy.sender

    build_opts =
      Keyword.merge(send_opts,
        tenant: Map.get(context, :tenant),
        source_context: Map.get(context, :source_context)
      )

    case sender.send(recipient, otp_code, build_opts) do
      {:error, reason} when not is_struct(reason) ->
        record_failure(input)

        {:error, SenderFailed.exception(sender: sender, reason: reason, strategy: strategy.name)}

      {:error, _} = error ->
        record_failure(input)
        error

      _ ->
        if input, do: Auditor.record_status_override(input, :success)
        :ok
    end
  end

  defp generate_code(strategy) do
    generator = strategy.otp_generator || Otp.DefaultGenerator

    generator.generate(
      length: strategy.otp_length,
      characters: strategy.otp_characters
    )
  end
end
