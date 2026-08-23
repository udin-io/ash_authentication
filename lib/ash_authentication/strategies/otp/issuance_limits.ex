# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.IssuanceLimits do
  @moduledoc """
  Ceilings on how many codes may be issued.

  `brute_force_strategy` counts codes guessed *wrong*. Nothing counts codes
  *sent*, and nothing knows the client address, so an attacker holding a list of
  valid identities can request a code against every one of them from a single
  address without tripping anything: each identity is individually under its
  limit, and the address is not a dimension anybody counts.

  Counted from the challenge store, which records both dimensions for every code
  it issues. See `issuance_limits` on the OTP strategy.
  """

  alias AshAuthentication.Strategy.Otp.ChallengeStore

  @doc """
  Is this request within every ceiling the strategy declares?

  Returns `:ok`, or `{:error, {dimension, limit, window_seconds}}` naming the
  ceiling that was reached.
  """
  @spec check(struct, String.t(), String.t() | nil, keyword) ::
          :ok | {:error, {:identity | :client_address, pos_integer, pos_integer}}
  def check(strategy, identity, client_address, context_opts) do
    Enum.reduce_while(strategy.issuance_limits, :ok, fn {dimension, {limit, window}}, :ok ->
      value = value_for(dimension, identity, client_address)
      window_seconds = seconds(window)
      since = DateTime.add(DateTime.utc_now(), -window_seconds, :second)

      if ChallengeStore.count_since(strategy, dimension, value, since, context_opts) >= limit do
        {:halt, {:error, {dimension, limit, window_seconds}}}
      else
        {:cont, :ok}
      end
    end)
  end

  defp value_for(:identity, identity, _client_address), do: identity
  defp value_for(:client_address, _identity, client_address), do: client_address

  defp seconds({value, :days}), do: value * 24 * 60 * 60
  defp seconds({value, :hours}), do: value * 60 * 60
  defp seconds({value, :minutes}), do: value * 60
  defp seconds({value, :seconds}), do: value
end
