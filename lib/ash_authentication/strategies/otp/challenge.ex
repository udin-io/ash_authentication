# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.Challenge do
  @moduledoc """
  A one-time code that has been issued, as its issuer sees it.

  Returned by the request and resend actions of any OTP strategy whose challenge
  store is active, and named by `id` on the step that completes it. The code
  itself is never on here — it went to the user, and the store keeps only enough
  to recognise it.
  """

  defstruct [:id, :strategy, :purpose, :identity, :expires_at, payload: %{}]

  @type t :: %__MODULE__{
          id: String.t(),
          strategy: atom,
          purpose: String.t(),
          identity: String.t(),
          expires_at: DateTime.t(),
          payload: map
        }
end
