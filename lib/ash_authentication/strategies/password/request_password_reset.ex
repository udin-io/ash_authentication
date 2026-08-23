# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Password.RequestPasswordReset do
  @moduledoc """
  Requests a password reset.

  This implementation performs three jobs:
  1. looks up the user with the given action and field
  2. if a matching user is found:
    a. a reset token is generated
    b. and the password reset sender is invoked

  In `mode :code` the token is replaced by a short one-time code recorded in the
  OTP challenge store, and the action answers `{:ok, challenge}` so that the
  reset step can name the challenge the code belongs to.
  """
  use Ash.Resource.Actions.Implementation

  alias AshAuthentication.{
    AddOn.AuditLog.Auditor,
    Errors.AuthenticationFailed,
    Errors.SenderFailed,
    Info,
    Strategy.Otp,
    Strategy.Otp.ChallengeStore,
    Strategy.Otp.IssuanceLimits,
    Strategy.Password,
    Strategy.Password.Resettable
  }

  require Logger

  @doc false
  @impl true
  def run(action_input, opts, context) do
    read_action = opts[:action]

    strategy = Info.strategy_for_action!(action_input.resource, action_input.action.name)

    cond do
      is_nil(strategy.resettable) or is_nil(strategy.resettable.sender) ->
        :ok

      strategy.resettable.mode == :code ->
        run_code_mode(action_input, strategy, read_action, context)

      true ->
        run_token_mode(action_input, strategy, read_action, context)
    end
  end

  # A reset code is a one-time code delivered to an identity, so it is issued on
  # a derived OTP channel and recorded in the same challenge store — rather than
  # a second copy of that machinery living here.
  defp run_code_mode(action_input, strategy, read_action, context) do
    channel = Resettable.code_channel(strategy)
    identity_field = strategy.identity_field
    identity = Ash.ActionInput.get_argument(action_input, identity_field)
    context_opts = Ash.Context.to_opts(context)
    address = ChallengeStore.client_address(context)

    case IssuanceLimits.check(channel, to_string(identity), address, context_opts) do
      {:error, _} ->
        Auditor.record_status_override(action_input, :failure)
        {:error, code_request_refused(strategy)}

      :ok ->
        issue_code(action_input, strategy, channel, read_action, identity, context, context_opts)
    end
  end

  defp issue_code(action_input, strategy, channel, read_action, identity, context, context_opts) do
    user = find_user(action_input, strategy, read_action, identity, context)

    # An identity nobody holds is answered with a challenge too, so that the
    # response cannot be used to tell which identities are registered. Its code
    # was never delivered, so nothing can ever complete it.
    recipient = user || to_string(identity)
    deliver? = not is_nil(user)

    case Otp.Request.issue(
           channel,
           nil,
           recipient,
           identity,
           %{},
           context_opts,
           context,
           deliver?
         ) do
      {:ok, challenge} ->
        Auditor.record_status_override(action_input, if(deliver?, do: :success, else: :failure))
        {:ok, challenge}

      {:error, _} = error ->
        Auditor.record_status_override(action_input, :failure)
        error

      _ ->
        Auditor.record_status_override(action_input, :failure)
        {:error, code_request_refused(strategy)}
    end
  end

  defp find_user(action_input, strategy, read_action, identity, context) do
    select_for_senders = Info.authentication_select_for_senders!(action_input.resource)

    action_input.resource
    |> Ash.Query.new()
    |> Ash.Query.set_context(%{private: %{ash_authentication?: true}})
    |> Ash.Query.for_read(read_action, %{strategy.identity_field => identity},
      tenant: context.tenant
    )
    |> Ash.Query.ensure_selected(select_for_senders)
    |> Ash.read_one()
    |> case do
      {:ok, user} -> user
      _ -> nil
    end
  end

  defp code_request_refused(strategy) do
    AuthenticationFailed.exception(
      strategy: strategy,
      caused_by: %{
        module: __MODULE__,
        strategy: strategy,
        action: :reset_request,
        reason: :unknown_identity,
        message: "Password reset code could not be issued"
      }
    )
  end

  defp run_token_mode(action_input, strategy, read_action, context) do
    if strategy.resettable && strategy.resettable.sender do
      identity_field = strategy.identity_field
      identity = Ash.ActionInput.get_argument(action_input, identity_field)
      select_for_senders = Info.authentication_select_for_senders!(action_input.resource)
      {sender, send_opts} = strategy.resettable.sender
      send_opts = Keyword.put(send_opts, :context, action_input.context)

      query_result =
        action_input.resource
        |> Ash.Query.new()
        |> Ash.Query.set_context(%{private: %{ash_authentication?: true}})
        |> Ash.Query.for_read(
          read_action,
          %{
            identity_field => identity
          },
          tenant: context.tenant
        )
        |> Ash.Query.ensure_selected(select_for_senders)
        |> Ash.read_one()

      with {:ok, user} when not is_nil(user) <- query_result,
           {:ok, token} <- Password.reset_token_for(strategy, user),
           :ok <- sender.send(user, token, Keyword.put(send_opts, :tenant, context.tenant)) do
        Auditor.record_status_override(action_input, :success)
        :ok
      else
        {:error, %SenderFailed{}} = error ->
          error

        {:error, reason} when not is_struct(reason) ->
          {:error,
           SenderFailed.exception(sender: sender, reason: reason, strategy: strategy.name)}

        {:ok, nil} ->
          Auditor.record_status_override(action_input, :failure)
          :ok

        {:error, error} ->
          Logger.warning("""
          Something went wrong resetting password for #{inspect(action_input.resource)} `#{identity}`

          #{Exception.format(:error, error)}
          """)

          :ok
      end
    else
      :ok
    end
  end
end
