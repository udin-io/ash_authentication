# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Plug.DispatcherTest do
  @moduledoc false
  use ExUnit.Case, async: true
  alias AshAuthentication.Plug.Dispatcher

  import Plug.Test, only: [conn: 3, put_peer_data: 2]

  describe "request context" do
    setup do
      [conn: conn(:post, "/auth/user/password/sign_in_with_token ", %{})]
    end

    test "preserves existing context", %{conn: conn} do
      context =
        conn
        |> Ash.PlugHelpers.set_context(%{existing: "context"})
        |> dispatch()
        |> Ash.PlugHelpers.get_context()

      assert context.existing == "context"
      assert Map.has_key?(context, :ash_authentication_request)
    end

    test "formats conn's remote_ip over peer_data", %{conn: conn} do
      context =
        conn
        |> Map.put(:remote_ip, {203, 0, 113, 56})
        |> put_peer_data(%{address: {192, 0, 2, 34}, port: 40_000})
        |> dispatch()
        |> Ash.PlugHelpers.get_context()

      assert context.ash_authentication_request.remote_ip == "203.0.113.56"
    end
  end

  describe "a strategy whose `sign_in_enabled?` is decided per request" do
    setup do
      Example.TenantAllowsCheck.reset()
      on_exit(&Example.TenantAllowsCheck.reset/0)
      :ok
    end

    test "dispatches the sign-in when the check permits it" do
      strategy = AshAuthentication.Info.strategy!(Example.UserWithOtp, :tenant_gated)

      conn =
        :post
        |> conn("/auth/user_with_otp/tenant_gated/sign_in", %{})
        |> Dispatcher.call({:sign_in, strategy, Example.AuthPlug})

      # A missing code is a failed sign-in, not a missing route.
      assert conn.status == 401
      assert Jason.decode!(conn.resp_body)["strategy"] == "tenant_gated"
    end

    test "answers as if the route did not exist when the check refuses" do
      Example.TenantAllowsCheck.allow([:some_other_tenant])
      strategy = AshAuthentication.Info.strategy!(Example.UserWithOtp, :tenant_gated)

      conn =
        :post
        |> conn("/auth/user_with_otp/tenant_gated/sign_in", %{})
        |> Dispatcher.call({:sign_in, strategy, Example.AuthPlug})

      body = Jason.decode!(conn.resp_body)
      assert body["reason"] == ":not_found"
      assert body["strategy"] == nil
      assert body["phase"] == nil
    end
  end

  defp dispatch(conn) do
    Dispatcher.call(
      conn,
      {:sign_in_with_token, AshAuthentication.Info.strategy!(Example.User, :password),
       AshAuthentication.Plug.Defaults}
    )
  end
end
