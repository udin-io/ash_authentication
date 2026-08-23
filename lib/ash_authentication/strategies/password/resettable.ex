# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Password.Resettable do
  @moduledoc """
  The entity used to store password reset information.
  """

  defstruct token_lifetime: nil,
            request_password_reset_action_name: nil,
            password_reset_action_name: nil,
            sender: nil,
            mode: :token,
            code_length: 6,
            code_characters: :digits_only,
            code_lifetime: {10, :minutes},
            sign_in_after_reset?: true,
            issuance_limits: [],
            __spark_metadata__: nil

  @type t :: %__MODULE__{
          token_lifetime: hours :: pos_integer,
          request_password_reset_action_name: atom,
          password_reset_action_name: atom,
          sender: {module, keyword},
          mode: :token | :code,
          code_length: pos_integer,
          code_characters: atom,
          code_lifetime: pos_integer | {pos_integer, atom},
          sign_in_after_reset?: boolean,
          issuance_limits: keyword,
          __spark_metadata__: Spark.Dsl.Entity.spark_meta()
        }

  alias AshAuthentication.Strategy.{Otp, Password}

  @doc """
  The code channel a `mode :code` reset issues its codes on.

  A reset code is a one-time code delivered to an identity, which is exactly what
  the OTP strategy's challenge store already does — so rather than growing a
  second copy of that machinery inside the password strategy, the reset borrows
  it through a derived OTP strategy standing for the reset channel.

  The channel is named after the reset action, and the challenge store keys
  everything on the strategy name, so a reset code lives in its own namespace: a
  code minted for a reset cannot be presented to a sign-in, and a code minted for
  a sign-in cannot reset a password.
  """
  @spec code_channel(Password.t()) :: Otp.t()
  def code_channel(%Password{resettable: %__MODULE__{} = resettable} = strategy) do
    %Otp{
      name: :"#{strategy.name}_password_reset",
      resource: strategy.resource,
      identity_field: strategy.identity_field,
      otp_length: resettable.code_length,
      otp_characters: resettable.code_characters,
      otp_lifetime: normalise_lifetime(resettable.code_lifetime),
      otp_generator: Otp.DefaultGenerator,
      case_sensitive?: false,
      single_use_token?: true,
      consume_on: :success,
      provider: :password_reset_code,
      registration_enabled?: false,
      sign_in_enabled?: false,
      issuance_limits: resettable.issuance_limits,
      request_action_name: resettable.request_password_reset_action_name,
      sign_in_action_name: resettable.password_reset_action_name,
      lookup_action_name: :"get_by_#{strategy.identity_field}",
      brute_force_strategy: strategy.brute_force_strategy,
      sender: resettable.sender
    }
  end

  defp normalise_lifetime(lifetime) when is_integer(lifetime), do: {lifetime, :minutes}
  defp normalise_lifetime(lifetime), do: lifetime
end
