# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.ErrorMessagesTest do
  @moduledoc false
  use DataCase, async: false

  import ExUnit.CaptureLog

  alias AshAuthentication.Errors.{AuthenticationFailed, UnconfirmedUser}
  alias AshAuthentication.{Info, Strategy}

  describe "a password strategy which declares messages" do
    setup do
      %{strategy: Info.strategy!(Example.UserWithTokenRequired, :password)}
    end

    test "reads them from the DSL", %{strategy: strategy} do
      assert strategy.error_messages[:unknown_identity] == "Invalid email or password."
      assert strategy.error_messages[:invalid_password] == "Invalid email or password."
    end

    test "an unknown identity says what the strategy declares", %{strategy: strategy} do
      assert {:error, error} =
               Strategy.action(
                 strategy,
                 :sign_in,
                 %{"email" => "nobody@example.com", "password" => "whatever-it-is"},
                 []
               )

      assert Exception.message(error) =~ "Invalid email or password."
    end

    test "a wrong password says the same thing", %{strategy: strategy} do
      user = register()

      assert {:error, error} =
               Strategy.action(
                 strategy,
                 :sign_in,
                 %{"email" => to_string(user.email), "password" => "not-the-password"},
                 []
               )

      assert Exception.message(error) =~ "Invalid email or password."
    end
  end

  describe "a strategy which declares nothing" do
    test "keeps the generic sentence" do
      strategy = Info.strategy!(Example.User, :password)
      assert strategy.error_messages == []

      assert {:error, error} =
               Strategy.action(
                 strategy,
                 :sign_in,
                 %{"username" => "nobody", "password" => "whatever-it-is"},
                 []
               )

      assert Exception.message(error) =~ "Authentication failed"
    end
  end

  describe "an OTP strategy which declares messages" do
    test "a bad code says what the strategy declares" do
      strategy = Info.strategy!(Example.UserWithOtp, :consume_verification)

      user =
        Example.UserWithOtp
        |> Ash.Changeset.for_create(:create, %{
          email: "messages_#{System.unique_integer([:positive])}@example.com"
        })
        |> Ash.create!()

      email = to_string(user.email)

      capture_log(fn ->
        assert :ok = Strategy.action(strategy, :request, %{"email" => email}, [])
      end)

      assert {:error, error} =
               Strategy.action(strategy, :sign_in, %{"email" => email, "otp" => "WRONG1"}, [])

      assert Exception.message(error) =~ "That code is wrong or has expired."
    end
  end

  describe "the `not_confirmed` reason" do
    test "an unconfirmed user gets the declared sentence" do
      strategy = %AshAuthentication.Strategy.Password{
        name: :password,
        error_messages: [not_confirmed: "Please confirm your account first."]
      }

      error =
        AuthenticationFailed.exception(
          strategy: strategy,
          caused_by:
            UnconfirmedUser.exception(
              resource: Example.User,
              field: :username,
              confirmation_field: :confirmed_at
            )
        )

      assert Exception.message(error) == "Please confirm your account first."
    end

    test "and the generic one when the strategy declares nothing" do
      strategy = %AshAuthentication.Strategy.Password{name: :password}

      error =
        AuthenticationFailed.exception(
          strategy: strategy,
          caused_by:
            UnconfirmedUser.exception(
              resource: Example.User,
              field: :username,
              confirmation_field: :confirmed_at
            )
        )

      assert Exception.message(error) == "Authentication failed"
    end
  end

  defp register do
    Example.UserWithTokenRequired
    |> Ash.Changeset.for_create(:register_with_password, %{
      email: "messages_#{System.unique_integer([:positive])}@example.com",
      password: "initial-password",
      password_confirmation: "initial-password"
    })
    |> Ash.create!()
  end
end
