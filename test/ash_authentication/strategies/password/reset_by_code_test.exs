# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Password.ResetByCodeTest do
  @moduledoc false
  use DataCase, async: false

  import ExUnit.CaptureLog

  alias AshAuthentication.{Info, Jwt, Strategy, TokenResource}

  @resource Example.UserWithTokenRequired

  setup do
    %{strategy: Info.strategy!(@resource, :code_reset)}
  end

  describe "configuration" do
    test "the mode and its options are read from the DSL", %{strategy: strategy} do
      assert strategy.resettable.mode == :code
      assert strategy.resettable.code_length == 6
      assert strategy.resettable.code_lifetime == {10, :minutes}
      refute strategy.resettable.sign_in_after_reset?
    end

    test "the reset action takes a challenge and a code, not a token", %{strategy: strategy} do
      action =
        Ash.Resource.Info.action(@resource, strategy.resettable.password_reset_action_name)

      names = Enum.map(action.arguments, & &1.name)

      assert :challenge_id in names
      assert :code in names
      refute :reset_token in names
    end

    test "a token-mode strategy is untouched" do
      strategy = Info.strategy!(@resource, :password)
      assert strategy.resettable.mode == :token
      assert strategy.resettable.sign_in_after_reset?

      action =
        Ash.Resource.Info.action(@resource, strategy.resettable.password_reset_action_name)

      assert :reset_token in Enum.map(action.arguments, & &1.name)
    end
  end

  describe "requesting a reset" do
    test "answers with a challenge and sends a code", %{strategy: strategy} do
      user = register()
      {result, code} = request(strategy, to_string(user.email))

      assert {:ok, challenge} = result
      assert challenge.identity == to_string(user.email)
      assert is_binary(code)
      assert String.length(code) == 6
    end

    test "an unknown identity answers in the same shape, with nothing sent", %{
      strategy: strategy
    } do
      {result, code} = request(strategy, "nobody_#{System.unique_integer([:positive])}@x.com")

      assert {:ok, challenge} = result
      assert is_binary(challenge.id)
      refute code
    end

    test "a challenge for an unknown identity cannot be completed", %{strategy: strategy} do
      {{:ok, challenge}, nil} =
        request(strategy, "nobody_#{System.unique_integer([:positive])}@x.com")

      assert {:error, _} = reset(strategy, challenge.id, "123456", "brand-new-password")
    end
  end

  describe "completing a reset" do
    test "changes the password", %{strategy: strategy} do
      user = register()
      {{:ok, challenge}, code} = request(strategy, to_string(user.email))

      assert {:ok, reset_user} = reset(strategy, challenge.id, code, "brand-new-password")
      assert reset_user.id == user.id

      sign_in = Info.strategy!(@resource, :password)

      assert {:ok, _} =
               Strategy.action(
                 sign_in,
                 :sign_in,
                 %{"email" => to_string(user.email), "password" => "brand-new-password"},
                 []
               )
    end

    test "mints no token when `sign_in_after_reset?` is false", %{strategy: strategy} do
      user = register()
      {{:ok, challenge}, code} = request(strategy, to_string(user.email))

      assert {:ok, reset_user} = reset(strategy, challenge.id, code, "brand-new-password")
      refute Map.get(reset_user.__metadata__, :token)
    end

    test "revokes the sessions that were open before it", %{strategy: strategy} do
      user = register()
      {:ok, _token, %{"jti" => session_jti}} = Jwt.token_for_user(user)
      {{:ok, challenge}, code} = request(strategy, to_string(user.email))

      assert {:ok, _} = reset(strategy, challenge.id, code, "brand-new-password")
      assert TokenResource.jti_revoked?(Example.Token, session_jti)
    end

    test "a wrong code changes nothing", %{strategy: strategy} do
      user = register()
      {{:ok, challenge}, _code} = request(strategy, to_string(user.email))

      assert {:error, _} = reset(strategy, challenge.id, "000000", "brand-new-password")

      sign_in = Info.strategy!(@resource, :password)

      assert {:ok, _} =
               Strategy.action(
                 sign_in,
                 :sign_in,
                 %{"email" => to_string(user.email), "password" => "initial-password"},
                 []
               )
    end

    test "the code cannot be spent twice", %{strategy: strategy} do
      user = register()
      {{:ok, challenge}, code} = request(strategy, to_string(user.email))

      assert {:ok, _} = reset(strategy, challenge.id, code, "brand-new-password")
      assert {:error, _} = reset(strategy, challenge.id, code, "another-new-password")
    end

    test "a code survives a reset which fails after the code was checked", %{strategy: strategy} do
      user = register()
      {{:ok, challenge}, code} = request(strategy, to_string(user.email))

      # Too short for the action's `min_length: 8` constraint: the code is
      # correct, the password is not.
      assert {:error, _} = reset(strategy, challenge.id, code, "short")

      assert {:ok, _} = reset(strategy, challenge.id, code, "brand-new-password")
    end

    test "a reset code cannot be used to sign in", %{strategy: strategy} do
      user = register()
      {{:ok, _challenge}, code} = request(strategy, to_string(user.email))

      otp = Info.strategy!(@resource, :sign_in_code)

      assert {:error, _} =
               Strategy.action(
                 otp,
                 :sign_in,
                 %{"email" => to_string(user.email), "otp" => code},
                 []
               )
    end
  end

  defp register do
    @resource
    |> Ash.Changeset.for_create(:register_with_password, %{
      email: "reset_code_#{System.unique_integer([:positive])}@example.com",
      password: "initial-password",
      password_confirmation: "initial-password"
    })
    |> Ash.create!()
  end

  defp request(strategy, email) do
    parent = self()

    log =
      capture_log(fn ->
        send(
          parent,
          {:result, Strategy.action(strategy, :reset_request, %{"email" => email}, [])}
        )
      end)

    receive do
      {:result, result} -> {result, extract_code(log)}
    after
      0 -> flunk("no result")
    end
  end

  defp reset(strategy, challenge_id, code, password) do
    Strategy.action(
      strategy,
      :reset,
      %{
        "challenge_id" => challenge_id,
        "code" => code,
        "password" => password,
        "password_confirmation" => password
      },
      []
    )
  end

  defp extract_code(log) do
    case Regex.scan(~r/Password reset code for [^,]+, code "([^"]+)"/, log) do
      [] -> nil
      matches -> matches |> List.last() |> List.last()
    end
  end
end
