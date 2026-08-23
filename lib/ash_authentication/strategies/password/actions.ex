# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Password.Actions do
  @moduledoc """
  Actions for the password strategy

  Provides the code interface for working with resources via a password
  strategy.
  """

  alias Ash.{Changeset, Error.Invalid.NoSuchAction, Query, Resource}

  alias AshAuthentication.{
    Errors,
    Info,
    Jwt,
    Strategy,
    Strategy.Otp.ChallengeStore,
    Strategy.Otp.SignInHelpers,
    Strategy.Password,
    Strategy.Password.Resettable,
    TokenResource
  }

  require Ash.Query

  @doc """
  Attempt to sign in a user.
  """
  @spec sign_in(Password.t(), map, keyword) ::
          {:ok, Resource.Record.t()} | {:error, Errors.AuthenticationFailed.t()}
  def sign_in(strategy, params, options)
      when is_struct(strategy, Password) and strategy.sign_in_enabled? != false do
    {context, options} = Keyword.pop(options, :context, [])

    context =
      context
      |> Map.new()
      |> Map.merge(%{
        private: %{
          ash_authentication?: true
        }
      })

    options =
      options
      |> Keyword.put_new_lazy(:domain, fn -> Info.domain!(strategy.resource) end)

    query =
      strategy.resource
      |> Query.new()
      |> Query.ensure_selected(List.wrap(strategy.require_confirmed_with))
      |> Query.set_context(context)
      |> Query.for_read(strategy.sign_in_action_name, params, options)

    query
    |> Ash.read()
    |> case do
      {:ok, [user]} ->
        check_confirmation(user, strategy, query)

      {:ok, []} ->
        {:error,
         Errors.AuthenticationFailed.exception(
           strategy: strategy,
           caused_by: %{
             module: __MODULE__,
             strategy: strategy,
             action: :sign_in,
             reason: :unknown_identity,
             message: "Query returned no users"
           }
         )}

      {:ok, _users} ->
        {:error,
         Errors.AuthenticationFailed.exception(
           strategy: strategy,
           caused_by: %{
             module: __MODULE__,
             strategy: strategy,
             action: :sign_in,
             reason: :unknown_identity,
             message: "Query returned too many users"
           }
         )}

      {:error, error} when is_struct(error, Errors.AuthenticationFailed) ->
        {:error, error}

      {:error, error} when is_exception(error) ->
        {:error,
         Errors.AuthenticationFailed.exception(
           strategy: strategy,
           caused_by: error
         )}

      {:error, error} ->
        {:error,
         Errors.AuthenticationFailed.exception(
           strategy: strategy,
           caused_by: %{
             module: __MODULE__,
             strategy: strategy,
             action: :sign_in,
             message: "Query returned error: #{inspect(error)}"
           }
         )}
    end
  end

  def sign_in(strategy, _params, _options) when is_struct(strategy, Password) do
    {:error,
     Errors.AuthenticationFailed.exception(
       strategy: strategy,
       caused_by: %{
         module: __MODULE__,
         strategy: strategy,
         action: :sign_in,
         message: "Attempt to sign in with sign in disabled."
       }
     )}
  end

  defp check_confirmation(user, strategy, query) do
    case strategy.require_confirmed_with do
      nil ->
        {:ok, user}

      field ->
        if user_confirmed?(user, field) do
          {:ok, user}
        else
          {:error,
           Errors.AuthenticationFailed.exception(
             strategy: strategy,
             query: query,
             caused_by:
               Errors.UnconfirmedUser.exception(
                 resource: strategy.resource,
                 field: strategy.identity_field,
                 confirmation_field: strategy.require_confirmed_with
               )
           )}
        end
    end
  end

  @doc """
  Attempt to sign in a previously-authenticated user with a short-lived sign in token.
  """
  @spec sign_in_with_token(Password.t(), map, keyword) ::
          {:ok, Resource.Record.t()} | {:error, any}
  def sign_in_with_token(strategy, params, options) when is_struct(strategy, Password) do
    options =
      options
      |> Keyword.put_new_lazy(:domain, fn -> Info.domain!(strategy.resource) end)
      |> Keyword.put_new(:skip_unknown_inputs, [:*])

    strategy.resource
    |> Query.new()
    |> Query.set_context(%{private: %{ash_authentication?: true}})
    |> Query.for_read(strategy.sign_in_with_token_action_name, params, options)
    |> Ash.read()
    |> case do
      {:ok, [user]} ->
        check_user(user, strategy)

      {:error, error} when is_struct(error, Errors.AuthenticationFailed) ->
        {:error, error}

      {:error, error} when is_exception(error) ->
        {:error,
         Errors.AuthenticationFailed.exception(
           strategy: strategy,
           caused_by: %{
             module: __MODULE__,
             strategy: strategy,
             action: strategy.sign_in_with_token_action_name,
             message: Exception.message(error)
           }
         )}

      {:error, reason} ->
        {:error,
         Errors.AuthenticationFailed.exception(
           strategy: strategy,
           caused_by: %{
             module: __MODULE__,
             strategy: strategy,
             action: strategy.sign_in_with_token_action_name,
             message: reason
           }
         )}
    end
  end

  @doc """
  Attempt to register a new user.
  """
  @spec register(Password.t(), map, keyword) :: {:ok, Resource.Record.t()} | {:error, any}
  def register(strategy, params, options)
      when is_struct(strategy, Password) and strategy.registration_enabled? == true do
    options =
      options
      |> Keyword.put_new_lazy(:domain, fn -> Info.domain!(strategy.resource) end)

    strategy.resource
    |> Changeset.new()
    |> Changeset.set_context(%{
      private: %{
        ash_authentication?: true
      }
    })
    |> Changeset.for_create(strategy.register_action_name, params, options)
    |> Ash.create()
    |> case do
      {:ok, user} -> check_user(user, strategy)
      other -> other
    end
  end

  def register(strategy, _params, _options) when is_struct(strategy, Password) do
    {:error,
     Errors.AuthenticationFailed.exception(
       strategy: strategy,
       caused_by: %{
         module: __MODULE__,
         strategy: strategy,
         action: :register,
         message: "Attempt to register a new user with registration disabled."
       }
     )}
  end

  @doc """
  Request a password reset.
  """
  @spec reset_request(Password.t(), map, keyword) :: :ok | {:error, any}
  def reset_request(
        %Password{resettable: %Password.Resettable{} = resettable} = strategy,
        params,
        options
      ) do
    case Ash.Resource.Info.action(
           strategy.resource,
           resettable.request_password_reset_action_name
         ) do
      nil ->
        {:error,
         NoSuchAction.exception(
           resource: strategy.resource,
           action: :reset_request,
           type: :action
         )}

      %{type: :action, name: action_name} ->
        options =
          options
          |> Keyword.put_new_lazy(:domain, fn -> Info.domain!(strategy.resource) end)

        strategy.resource
        |> Ash.ActionInput.new()
        |> Ash.ActionInput.set_context(%{
          private: %{
            ash_authentication?: true
          }
        })
        |> Ash.ActionInput.for_action(action_name, params, options)
        |> Ash.run_action()
        |> case do
          :ok -> :ok
          # `mode :code` answers with the challenge the code belongs to.
          {:ok, %AshAuthentication.Strategy.Otp.Challenge{} = challenge} -> {:ok, challenge}
          {:ok, _} -> :ok
          {:error, reason} -> {:error, reason}
        end
    end
  end

  def reset_request(%Password{} = strategy, _params, _options),
    do:
      {:error,
       NoSuchAction.exception(resource: strategy.resource, action: :reset_request, type: :action)}

  @doc """
  Attempt to change a user's password using a reset token.
  """
  @spec reset(Password.t(), map, keyword) :: {:ok, Resource.Record.t()} | {:error, any}
  def reset(
        %Password{resettable: %Password.Resettable{mode: :code}} = strategy,
        params,
        options
      ),
      do: reset_with_code(strategy, params, options)

  def reset(
        %Password{resettable: %Password.Resettable{} = resettable} = strategy,
        params,
        options
      ) do
    with {:ok, token} <- Map.fetch(params, "reset_token"),
         {:ok, %{"sub" => subject}, resource} <- Jwt.verify(token, strategy.resource, options),
         {:ok, user} <- AshAuthentication.subject_to_user(subject, resource, options) do
      options =
        options
        |> Keyword.put_new_lazy(:domain, fn -> Info.domain!(strategy.resource) end)

      revoke_opts =
        Keyword.put(
          options,
          :store_all_tokens?,
          Info.authentication_tokens_store_all_tokens?(resource)
        )

      user
      |> Changeset.new()
      |> Changeset.set_context(%{
        private: %{
          ash_authentication?: true
        }
      })
      |> Changeset.for_update(resettable.password_reset_action_name, params, options)
      |> Changeset.after_action(&revoke_reset_token(&1, &2, resource, token, revoke_opts))
      |> Ash.update()
    else
      {:error, %Changeset{} = changeset} -> {:error, changeset}
      _ -> {:error, Errors.InvalidToken.exception(type: :reset)}
    end
  end

  def reset(strategy, _params, _options) when is_struct(strategy, Password),
    do: {:error, NoSuchAction.exception(resource: strategy.resource, action: :reset, type: :read)}

  defp revoke_reset_token(_changeset, record, resource, token, opts) do
    token_resource = Info.authentication_tokens_token_resource!(resource)

    # Something earlier in this same transaction may already have revoked it. The
    # `log_out_everywhere` add-on with `apply_on_password_change?` sweeps every
    # stored token for the subject, and a reset token is stored with purpose
    # "user" like any other, so the sweep catches the very token this flow is
    # spending. Revoking it again fails, and the caller would be handed an error
    # with the new password already written — so when it is already unusable,
    # which is the entire outcome this hook exists to produce, there is nothing
    # left to do.
    if already_revoked?(token_resource, token, opts) do
      {:ok, record}
    else
      case TokenResource.revoke(token_resource, token, opts) do
        :ok -> {:ok, record}
        {:error, reason} -> {:error, reason}
      end
    end
  end

  # `mode :code`. The user is found from the challenge the code was issued for,
  # never from this request: a caller able to name the identity alongside a code
  # it holds could reset somebody else's password.
  defp reset_with_code(
         %Password{resettable: resettable} = strategy,
         params,
         options
       ) do
    channel = Resettable.code_channel(strategy)
    challenge_id = param(params, "challenge_id")
    code = param(params, "code")
    context_opts = Keyword.take(options, [:actor, :authorize?, :tenant, :tracer, :context])

    with {:ok, challenge} <- fetch_challenge(strategy, channel, challenge_id, context_opts),
         true <- ChallengeStore.code_matches?(channel, challenge, code, context_opts),
         {:ok, user} when not is_nil(user) <-
           find_by_identity(strategy, Map.get(challenge, "identity"), context_opts) do
      options = Keyword.put_new_lazy(options, :domain, fn -> Info.domain!(strategy.resource) end)

      user
      |> Changeset.new()
      |> Changeset.set_context(%{private: %{ash_authentication?: true}})
      |> Changeset.for_update(resettable.password_reset_action_name, params, options)
      |> Changeset.before_action(&revoke_sessions(&1, strategy, context_opts))
      |> Changeset.after_action(
        &spend_code(&1, &2, channel, challenge_id, challenge, context_opts)
      )
      |> Ash.update()
      |> case do
        {:ok, record} -> {:ok, record}
        {:error, %Changeset{} = changeset} -> {:error, changeset}
        {:error, reason} -> {:error, reason}
      end
    else
      {:error, %Changeset{} = changeset} -> {:error, changeset}
      _ -> {:error, invalid_reset_code(strategy)}
    end
  end

  defp fetch_challenge(strategy, channel, challenge_id, context_opts) do
    case ChallengeStore.fetch(channel, challenge_id, context_opts) do
      {:ok, challenge} -> {:ok, challenge}
      :error -> {:error, invalid_reset_code(strategy)}
    end
  end

  defp find_by_identity(strategy, identity, context_opts) do
    strategy.resource
    |> Query.new()
    |> Query.set_context(%{private: %{ash_authentication?: true}})
    |> Query.for_read(
      :"get_by_#{strategy.identity_field}",
      %{strategy.identity_field => identity},
      Keyword.take(context_opts, [:actor, :authorize?, :tenant, :tracer])
    )
    |> Ash.read_one()
  end

  # A reset by code is what somebody does when they have lost access, so the
  # sessions opened before it must not survive it. Delegated to the
  # `log_out_everywhere` add-on when the resource has one, so that its `on_revoke`
  # hook closes live connections too; otherwise the stored tokens are swept
  # directly. Done before the password is written so that the session minted for
  # this reset is not caught by its own sweep.
  defp revoke_sessions(changeset, strategy, context_opts) do
    user = changeset.data

    case Info.strategy(strategy.resource, :log_out_everywhere) do
      {:ok, log_out} ->
        Strategy.action(log_out, :log_out_everywhere, %{user: user}, context_opts)
        changeset

      _ ->
        sweep_stored_tokens(strategy, user, context_opts)
        changeset
    end
  end

  defp sweep_stored_tokens(strategy, user, context_opts) do
    with {:ok, token_resource} <- Info.authentication_tokens_token_resource(strategy.resource),
         {:ok, action} <-
           TokenResource.Info.token_revocation_revoke_all_stored_for_subject_action_name(
             token_resource
           ) do
      token_resource
      |> Query.filter(purpose not in ["revocation"])
      |> Ash.bulk_update(
        action,
        %{subject: AshAuthentication.user_to_subject(user)},
        Keyword.merge(context_opts,
          strategy: [:atomic, :atomic_batches, :stream],
          context: %{private: %{ash_authentication?: true}},
          authorize?: false,
          return_errors?: true
        )
      )
    end

    :ok
  end

  defp spend_code(_changeset, record, channel, challenge_id, challenge, context_opts) do
    token_resource = Info.authentication_tokens_token_resource!(channel.resource)
    code_jti = Map.get(challenge, "code_jti")
    subject = AshAuthentication.user_to_subject(record)

    case SignInHelpers.verify_token(channel, token_resource, code_jti, subject, context_opts) do
      {:ok, {:pending, _, _} = pending} ->
        SignInHelpers.consume_pending(channel, token_resource, pending, context_opts)
        ChallengeStore.retire(channel, challenge_id, challenge, context_opts)
        {:ok, record}

      {:ok, :consumed} ->
        ChallengeStore.retire(channel, challenge_id, challenge, context_opts)
        {:ok, record}

      _ ->
        {:error, Errors.InvalidToken.exception(type: :reset)}
    end
  end

  defp invalid_reset_code(strategy) do
    Errors.AuthenticationFailed.exception(
      strategy: strategy,
      caused_by:
        Errors.InvalidToken.exception(
          field: :code,
          reason: "Invalid or expired reset code",
          type: :otp
        )
    )
  end

  defp param(params, key),
    do: Map.get(params, key) || Map.get(params, String.to_existing_atom(key))

  defp already_revoked?(token_resource, token, opts) do
    case Jwt.peek(token) do
      {:ok, %{"jti" => jti}} ->
        TokenResource.jti_revoked?(
          token_resource,
          jti,
          Keyword.delete(opts, :store_all_tokens?)
        )

      _ ->
        false
    end
  end

  defp user_confirmed?(user, field) do
    case Map.get(user, field) do
      %Ash.NotLoaded{} -> false
      %Ash.ForbiddenField{} -> false
      nil -> false
      _ -> true
    end
  end

  defp check_user(user, %Password{require_confirmed_with: nil}) do
    {:ok, user}
  end

  defp check_user(user, %Password{require_confirmed_with: value} = strategy) do
    if is_nil(Map.get(user, value)) do
      {:error,
       Errors.AuthenticationFailed.exception(
         strategy: strategy,
         caused_by: %Ash.Error.Forbidden{
           errors: [
             %AshAuthentication.Errors.UnconfirmedUser{}
           ]
         }
       )}
    else
      {:ok, user}
    end
  end
end
