# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.AddOns.LogOutEverywhereResetTest do
  @moduledoc """
  `apply_on_password_change? true` plus `resettable` used to break password
  resets outright: the add-on's in-transaction sweep revokes every stored token
  for the subject, and a reset token is stored with purpose `"user"` like any
  other, so the flow's own revocation of the token it just spent found it
  already revoked and returned an error.
  """
  use DataCase, async: false

  import ExUnit.CaptureLog

  alias AshAuthentication.{Info, Jwt, Strategy, TokenResource}

  setup do
    %{strategy: Info.strategy!(Example.UserWithTokenRequired, :password)}
  end

  test "a reset succeeds when log_out_everywhere applies on password change", %{
    strategy: strategy
  } do
    user = register(strategy)
    reset_token = request_reset(strategy, user)

    assert {:ok, reset_user} =
             Strategy.action(
               strategy,
               :reset,
               %{
                 "reset_token" => reset_token,
                 "password" => "new-password-please",
                 "password_confirmation" => "new-password-please"
               },
               []
             )

    assert reset_user.id == user.id
  end

  test "the reset token cannot be used a second time", %{strategy: strategy} do
    user = register(strategy)
    reset_token = request_reset(strategy, user)

    assert {:ok, _} =
             Strategy.action(
               strategy,
               :reset,
               %{
                 "reset_token" => reset_token,
                 "password" => "new-password-please",
                 "password_confirmation" => "new-password-please"
               },
               []
             )

    assert TokenResource.token_revoked?(Example.Token, reset_token)

    assert {:error, _} =
             Strategy.action(
               strategy,
               :reset,
               %{
                 "reset_token" => reset_token,
                 "password" => "another-password-here",
                 "password_confirmation" => "another-password-here"
               },
               []
             )
  end

  test "sessions opened before the reset are still revoked by it", %{strategy: strategy} do
    user = register(strategy)
    {:ok, _token, %{"jti" => session_jti}} = Jwt.token_for_user(user)
    reset_token = request_reset(strategy, user)

    assert {:ok, _} =
             Strategy.action(
               strategy,
               :reset,
               %{
                 "reset_token" => reset_token,
                 "password" => "new-password-please",
                 "password_confirmation" => "new-password-please"
               },
               []
             )

    assert TokenResource.jti_revoked?(Example.Token, session_jti)
  end

  defp register(strategy) do
    Example.UserWithTokenRequired
    |> Ash.Changeset.for_create(:register_with_password, %{
      email: "reset_#{System.unique_integer([:positive])}@example.com",
      password: "initial-password",
      password_confirmation: "initial-password"
    })
    |> Ash.create!()
  end

  defp request_reset(strategy, user) do
    log =
      capture_log(fn ->
        assert :ok =
                 Strategy.action(
                   strategy,
                   :reset_request,
                   %{"email" => to_string(user.email)},
                   []
                 )
      end)

    [[_, token]] = Regex.scan(~r/token "([^"]+)"/, log)
    token
  end
end
