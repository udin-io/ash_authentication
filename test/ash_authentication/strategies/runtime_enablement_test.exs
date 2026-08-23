# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.RuntimeEnablementTest do
  @moduledoc false
  use DataCase, async: false

  import ExUnit.CaptureLog

  alias AshAuthentication.{Info, Strategy, Strategy.Enabled}

  setup do
    Example.TenantAllowsCheck.reset()
    on_exit(&Example.TenantAllowsCheck.reset/0)
    %{strategy: Info.strategy!(Example.UserWithOtp, :tenant_gated)}
  end

  describe "the switch" do
    test "carries the check rather than a boolean", %{strategy: strategy} do
      assert strategy.sign_in_enabled? == {Example.TenantAllowsCheck, []}
    end

    test "the action and route are still generated", %{strategy: strategy} do
      assert Ash.Resource.Info.action(strategy.resource, :sign_in_with_tenant_gated)
      assert :sign_in in Strategy.actions(strategy)
      assert :sign_in in Strategy.phases(strategy)
      assert Enum.any?(Strategy.routes(strategy), &match?({_path, :sign_in}, &1))
    end
  end

  describe "signing in" do
    test "succeeds when the check permits it", %{strategy: strategy} do
      %{email: email, code: code} = request_code(strategy)

      assert {:ok, user} =
               Strategy.action(strategy, :sign_in, %{"email" => email, "otp" => code}, [])

      assert to_string(user.email) == email
    end

    test "is refused when the check does not", %{strategy: strategy} do
      %{email: email, code: code} = request_code(strategy)
      Example.TenantAllowsCheck.allow([:some_other_tenant])

      assert {:error, _} =
               Strategy.action(strategy, :sign_in, %{"email" => email, "otp" => code}, [])
    end

    test "a refusal does not spend the code", %{strategy: strategy} do
      %{email: email, code: code} = request_code(strategy)

      Example.TenantAllowsCheck.allow([:some_other_tenant])

      assert {:error, _} =
               Strategy.action(strategy, :sign_in, %{"email" => email, "otp" => code}, [])

      Example.TenantAllowsCheck.reset()

      assert {:ok, _} =
               Strategy.action(strategy, :sign_in, %{"email" => email, "otp" => code}, [])
    end
  end

  describe "Enabled" do
    test "a literal false is never enabled" do
      refute Enabled.statically_enabled?(false)
      refute Enabled.runtime?(false)
      refute Enabled.enabled?(false, %{name: :x}, [])
    end

    test "a literal true always is" do
      assert Enabled.statically_enabled?(true)
      refute Enabled.runtime?(true)
      assert Enabled.enabled?(true, %{name: :x}, [])
    end

    test "a check is statically enabled and decided at runtime" do
      assert Enabled.statically_enabled?({Example.TenantAllowsCheck, []})
      assert Enabled.runtime?({Example.TenantAllowsCheck, []})
      assert Enabled.runtime?(Example.TenantAllowsCheck)
    end

    test "a bare module is accepted as well as a tuple" do
      assert Enabled.enabled?(Example.TenantAllowsCheck, %{name: :x}, tenant: :anything)
      Example.TenantAllowsCheck.allow([:only_this])
      refute Enabled.enabled?(Example.TenantAllowsCheck, %{name: :x}, tenant: :not_this)
      assert Enabled.enabled?(Example.TenantAllowsCheck, %{name: :x}, tenant: :only_this)
    end

    test "a check which raises refuses the strategy rather than crashing the request" do
      log =
        capture_log(fn ->
          refute Enabled.enabled?(Example.RaisingCheck, %{name: :boom}, [])
        end)

      assert log =~ "Example.RaisingCheck raised"
    end
  end

  defp request_code(strategy) do
    user =
      Example.UserWithOtp
      |> Ash.Changeset.for_create(:create, %{
        email: "gated_#{System.unique_integer([:positive])}@example.com"
      })
      |> Ash.create!()

    email = to_string(user.email)

    code =
      capture_log(fn ->
        assert :ok = Strategy.action(strategy, :request, %{"email" => email}, [])
      end)
      |> extract_code("Tenant-gated request for #{email}")

    %{email: email, code: code}
  end

  defp extract_code(log, prefix) do
    [[_, code]] = Regex.scan(~r/#{Regex.escape(prefix)}, code "([^"]+)"/, log)
    code
  end
end
