# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.AddOns.LogOutEverywhereOnRevokeTest do
  @moduledoc false
  use DataCase, async: false

  import ExUnit.CaptureLog

  alias AshAuthentication.{Info, Strategy}

  setup do
    Example.LogOutEverywhereHook.subscribe()
    on_exit(&Example.LogOutEverywhereHook.unsubscribe/0)

    %{
      log_out: Info.strategy!(Example.UserWithTokenRequired, :log_out_everywhere),
      password: Info.strategy!(Example.UserWithTokenRequired, :password)
    }
  end

  test "the hook is configured from the DSL", %{log_out: log_out} do
    assert log_out.on_revoke == {Example.LogOutEverywhereHook, :disconnect}
  end

  test "the hook is called with the user when tokens are revoked", %{log_out: log_out} do
    user = register()

    assert :ok = Strategy.action(log_out, :log_out_everywhere, %{user: user}, [])

    assert_receive {:logged_out_everywhere, hooked}
    assert hooked.id == user.id
  end

  test "the hook is called when a password change revokes everything", %{password: password} do
    user = register()
    reset_token = request_reset(password, user)

    assert {:ok, _} =
             Strategy.action(
               password,
               :reset,
               %{
                 "reset_token" => reset_token,
                 "password" => "new-password-please",
                 "password_confirmation" => "new-password-please"
               },
               []
             )

    assert_receive {:logged_out_everywhere, hooked}
    assert hooked.id == user.id
  end

  test "an add-on with no hook configured revokes without one" do
    strategy = Info.strategy!(Example.UserWithRememberMe, :log_out_everywhere)
    assert strategy.on_revoke == nil

    user = build_user_with_remember_me()
    assert :ok = Strategy.action(strategy, :log_out_everywhere, %{user: user}, [])
    refute_receive {:logged_out_everywhere, _}
  end

  defp register do
    Example.UserWithTokenRequired
    |> Ash.Changeset.for_create(:register_with_password, %{
      email: "on_revoke_#{System.unique_integer([:positive])}@example.com",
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
