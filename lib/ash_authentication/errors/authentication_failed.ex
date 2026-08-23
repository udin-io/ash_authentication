# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Errors.AuthenticationFailed do
  @moduledoc """
  A generic, authentication failed error.
  """
  use Splode.Error,
    fields: [
      caused_by: %{},
      changeset: nil,
      field: nil,
      query: nil,
      strategy: nil
    ],
    class: :forbidden

  alias AshAuthentication.Debug
  alias AshAuthentication.Errors.{InvalidToken, UnconfirmedUser}
  alias AshAuthentication.Strategy.ErrorMessages

  @type t :: Exception.t()

  @impl true
  def exception(args) do
    args
    |> super()
    |> Debug.describe()
  end

  @doc """
  The message to show for this failure.

  Every way of failing to authenticate says the same thing by default, because
  saying different things is how an account-enumeration oracle is built. A
  strategy which declares `error_messages` replaces that sentence with its own
  copy for the reasons it declares — see
  `AshAuthentication.Strategy.ErrorMessages`. Resolving it here rather than at
  each place a failure is raised means every strategy which grows the option gets
  it everywhere at once.
  """
  @impl true
  def message(%{strategy: strategy, caused_by: caused_by}) do
    with reason when not is_nil(reason) <- reason(caused_by),
         declared when is_binary(declared) <- ErrorMessages.message_for(strategy, reason) do
      declared
    else
      _ -> "Authentication failed"
    end
  end

  def message(_), do: "Authentication failed"

  # A failure is usually raised deep inside a preparation and then wrapped: by
  # Ash on its way out of the action, and again by the strategy's own action
  # module. The reason is whatever the innermost thing that knew it says, so this
  # walks down through the wrappers to find it.
  defp reason(%UnconfirmedUser{}), do: :not_confirmed
  defp reason(%InvalidToken{type: :otp}), do: :invalid_code
  defp reason(%__MODULE__{caused_by: caused_by}), do: reason(caused_by)
  defp reason(%{reason: reason}) when is_atom(reason) and not is_nil(reason), do: reason
  defp reason(%{errors: [_ | _] = errors}), do: Enum.find_value(errors, &reason/1)
  defp reason(_caused_by), do: nil
end
