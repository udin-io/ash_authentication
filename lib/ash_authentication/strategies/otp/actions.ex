# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.Actions do
  @moduledoc """
  Actions for the OTP strategy.

  Provides the code interface for working with user resources for OTP
  authentication.
  """

  alias Ash.{ActionInput, Changeset, Query, Resource}
  alias AshAuthentication.{Errors, Info, Strategy.Otp}

  @doc """
  Request an OTP code for a user.

  Answers `:ok` for a strategy which keeps no challenges, and
  `{:ok, challenge}` for one which does — the challenge being what the step that
  completes the flow names, and what a resend supersedes.
  """
  @spec request(Otp.t(), map, keyword) :: :ok | {:ok, Otp.Challenge.t()} | {:error, any}
  def request(strategy, params, options) do
    options =
      options
      |> Keyword.put_new_lazy(:domain, fn ->
        Info.domain!(strategy.resource)
      end)

    strategy.resource
    |> ActionInput.new()
    |> ActionInput.set_context(%{private: %{ash_authentication?: true}})
    |> ActionInput.for_action(strategy.request_action_name, params, options)
    |> Ash.run_action()
    |> case do
      :ok -> :ok
      {:ok, challenge} -> {:ok, challenge}
      {:error, reason} -> {:error, reason}
    end
  end

  @doc """
  Check an OTP code without signing anybody in.

  Returns `{:ok, true}` when the code is valid for the given identity and
  `{:ok, false}` when it is not — including when the identity is unknown, so
  that verification cannot be used to enumerate users. Only available when the
  strategy sets `verify_enabled? true`.
  """
  @spec verify(Otp.t(), map, keyword) :: {:ok, boolean} | {:error, any}
  def verify(strategy, params, options) do
    options = Keyword.put_new_lazy(options, :domain, fn -> Info.domain!(strategy.resource) end)

    strategy.resource
    |> ActionInput.new()
    |> ActionInput.set_context(%{private: %{ash_authentication?: true}})
    |> ActionInput.for_action(strategy.verify_action_name, params, options)
    |> Ash.run_action()
    |> case do
      {:ok, result} ->
        {:ok, result}

      {:error, error} when is_exception(error) ->
        {:error, Errors.AuthenticationFailed.exception(strategy: strategy, caused_by: error)}

      {:error, error} ->
        {:error,
         Errors.AuthenticationFailed.exception(
           strategy: strategy,
           caused_by: %{
             module: __MODULE__,
             strategy: strategy,
             action: :verify,
             message: "Action returned error: #{inspect(error)}"
           }
         )}
    end
  end

  @doc """
  Issue a fresh code for an existing challenge, retiring the one it supersedes.
  """
  @spec resend(Otp.t(), map, keyword) :: {:ok, Otp.Challenge.t()} | {:error, any}
  def resend(strategy, params, options) do
    options = Keyword.put_new_lazy(options, :domain, fn -> Info.domain!(strategy.resource) end)

    strategy.resource
    |> ActionInput.new()
    |> ActionInput.set_context(%{private: %{ash_authentication?: true}})
    |> ActionInput.for_action(strategy.resend_action_name, params, options)
    |> Ash.run_action()
    |> case do
      {:ok, challenge} -> {:ok, challenge}
      {:error, error} -> {:error, wrap(strategy, :resend, error)}
    end
  end

  @doc """
  Complete a two-step registration using the code delivered for its challenge.
  """
  @spec complete(Otp.t(), map, keyword) ::
          {:ok, Resource.Record.t()} | {:error, Errors.AuthenticationFailed.t()}
  def complete(strategy, params, options) do
    strategy.resource
    |> Changeset.new()
    |> Changeset.set_context(%{private: %{ash_authentication?: true}})
    |> Changeset.for_create(strategy.complete_action_name, params, options)
    |> Ash.create()
    |> case do
      {:ok, record} -> {:ok, record}
      {:error, error} -> {:error, wrap(strategy, :complete, error)}
    end
  end

  defp wrap(_strategy, _action, %Errors.AuthenticationFailed{} = error), do: error

  defp wrap(strategy, _action, error) when is_exception(error),
    do: Errors.AuthenticationFailed.exception(strategy: strategy, caused_by: error)

  defp wrap(strategy, action, error) do
    Errors.AuthenticationFailed.exception(
      strategy: strategy,
      caused_by: %{
        module: __MODULE__,
        strategy: strategy,
        action: action,
        message: "Action returned error: #{inspect(error)}"
      }
    )
  end

  @doc """
  Attempt to sign a user in via OTP code.
  """
  @spec sign_in(Otp.t(), map, keyword) ::
          {:ok, Resource.Record.t()} | {:error, Errors.AuthenticationFailed.t()}
  def sign_in(strategy, params, options) do
    if strategy.registration_enabled? do
      sign_in_with_registration(strategy, params, options)
    else
      sign_in_without_registration(strategy, params, options)
    end
  end

  defp sign_in_with_registration(strategy, params, options) do
    strategy.resource
    |> Changeset.new()
    |> Changeset.set_context(%{private: %{ash_authentication?: true}})
    |> Changeset.for_create(strategy.sign_in_action_name, params, options)
    |> Ash.create()
    |> case do
      {:ok, record} ->
        {:ok, record}

      {:error, error} ->
        {:error,
         Errors.AuthenticationFailed.exception(
           strategy: strategy,
           caused_by: error
         )}
    end
  end

  defp sign_in_without_registration(strategy, params, options) do
    options =
      options
      |> Keyword.put_new_lazy(:domain, fn -> Info.domain!(strategy.resource) end)

    strategy.resource
    |> Query.new()
    |> Query.set_context(%{private: %{ash_authentication?: true}})
    |> Query.for_read(strategy.sign_in_action_name, params, options)
    |> Ash.read()
    |> case do
      {:ok, [user]} ->
        {:ok, user}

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
end
