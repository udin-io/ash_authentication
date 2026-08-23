# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule Example.LogOutEverywhereHook do
  @moduledoc """
  Stands in for the endpoint an application would disconnect live sockets on.

  Records the call by messaging whichever process asked to be told, which is how
  a test observes that the hook ran without reaching inside the add-on.
  """

  @doc "Ask to be sent `{:logged_out_everywhere, user}` when the hook fires."
  @spec subscribe() :: :ok
  def subscribe, do: :persistent_term.put({__MODULE__, :subscriber}, self())

  @doc "Stop listening, and make the hook a no-op again."
  @spec unsubscribe() :: :ok
  def unsubscribe, do: :persistent_term.erase({__MODULE__, :subscriber}) && :ok

  @doc false
  def disconnect(user) do
    case :persistent_term.get({__MODULE__, :subscriber}, nil) do
      nil -> :ok
      pid -> send(pid, {:logged_out_everywhere, user})
    end

    :ok
  end
end
