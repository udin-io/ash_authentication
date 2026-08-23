# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.ErrorMessages do
  @moduledoc """
  Per-strategy failure messages.

  Anti-enumeration means one sentence for every way a sign-in can fail, and that
  sentence is product copy. Reaching it by wrapping the generated action is a
  whole module for one string, so strategies which can fail in ways a user sees
  accept the strings directly:

  ```elixir
  password :password do
    identity_field :phone

    error_messages [
      unknown_identity: "Invalid phone number or password.",
      invalid_password: "Invalid phone number or password.",
      not_confirmed: "Please confirm your account first."
    ]
  end
  ```

  The message replaces the generic `"Authentication failed"` on the
  `AshAuthentication.Errors.AuthenticationFailed` the strategy raises. Nothing
  else about the error changes — same struct, same class, same `caused_by` — so
  anything already matching on it keeps working, and a reason with no message
  declared for it keeps the generic sentence.

  Declaring different messages for different reasons is a deliberate choice with
  consequences: `unknown_identity` and `invalid_password` are the two halves of
  an account-enumeration oracle, and giving them different strings tells an
  attacker which addresses are registered. Give them the same sentence unless you
  have decided otherwise on purpose.
  """

  @typedoc """
  Why authentication failed, as far as the person in front of the screen is
  concerned.

  - `:unknown_identity` — no user matched the identity that was submitted.
  - `:invalid_password` — a user matched, but the password did not.
  - `:not_confirmed` — the credentials were right but the account is
    unconfirmed, and the strategy sets `require_confirmed_with`.
  - `:invalid_code` — a submitted one-time code was wrong, already spent, or
    expired.
  """
  @type reason :: :unknown_identity | :invalid_password | :not_confirmed | :invalid_code

  @doc """
  The schema for an `error_messages` option, given the reasons a strategy can
  actually fail for.

  Strategies list only their own reasons so that a message declared for something
  that strategy can never do is a compile-time error rather than a string nobody
  ever sees.
  """
  @spec option([reason]) :: keyword
  def option(reasons) do
    [
      type:
        {:keyword_list,
         Enum.map(reasons, fn reason ->
           {reason, [type: :string, required: false, doc: doc_for(reason)]}
         end)},
      default: [],
      required: false,
      doc: """
      Messages to show instead of the generic "Authentication failed", keyed by
      the reason the attempt failed. See
      `AshAuthentication.Strategy.ErrorMessages` — in particular, on why
      `unknown_identity` and `invalid_password` usually want the same sentence.
      """
    ]
  end

  @doc """
  The message this strategy declares for a reason, or `nil` when it declares none.
  """
  @spec message_for(struct | nil, reason) :: String.t() | nil
  def message_for(%{error_messages: messages}, reason) when is_list(messages),
    do: Keyword.get(messages, reason)

  def message_for(_strategy, _reason), do: nil

  defp doc_for(:unknown_identity), do: "Shown when no user matches the submitted identity."
  defp doc_for(:invalid_password), do: "Shown when the user exists but the password is wrong."
  defp doc_for(:not_confirmed), do: "Shown when the account has not been confirmed."
  defp doc_for(:invalid_code), do: "Shown when a one-time code is wrong, spent or expired."
end
