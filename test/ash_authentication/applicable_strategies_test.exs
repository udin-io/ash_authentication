# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.ApplicableStrategiesTest do
  @moduledoc false
  use DataCase, async: false

  alias AshAuthentication.Info

  setup do
    Example.TenantAllowsCheck.reset()
    on_exit(&Example.TenantAllowsCheck.reset/0)
    :ok
  end

  describe "generation" do
    test "an action is generated when two strategies share an identity field" do
      assert Ash.Resource.Info.action(Example.UserWithTokenRequired, :applicable_strategies)
    end

    test "no action is generated when only one strategy takes the identity field" do
      # A login screen with one factor has nothing to decide between.
      refute Ash.Resource.Info.action(
               Example.UserWithSignInTokensOnly,
               :applicable_strategies
             )
    end

    test "none is generated when the resource turns it off" do
      refute Info.authentication_applicable_strategies?(Example.UserWithOtp)
      refute Ash.Resource.Info.action(Example.UserWithOtp, :applicable_strategies)
    end

    test "the option is readable" do
      assert Info.authentication_applicable_strategies?(Example.UserWithTokenRequired)

      assert Info.authentication_applicable_strategies_action_name!(Example.UserWithTokenRequired) ==
               :applicable_strategies
    end
  end

  describe "an account with a password" do
    test "gets both factors" do
      user = register_with_password()

      assert {:ok, strategies} = applicable(user.email)
      assert :password in strategies
      assert :sign_in_code in strategies
    end
  end

  describe "an account which has never set a password" do
    test "gets only the factors it can use" do
      user = register_without_password()

      assert {:ok, strategies} = applicable(user.email)
      refute :password in strategies
      assert :sign_in_code in strategies
    end
  end

  describe "an identity nobody holds" do
    test "answers with the strategies which would apply, so existence does not leak" do
      known = register_with_password()

      assert {:ok, for_known} = applicable(known.email)
      assert {:ok, for_unknown} = applicable("nobody_#{System.unique_integer([:positive])}@x.com")

      assert Enum.sort(for_unknown) == Enum.sort(for_known)
    end
  end

  describe "a strategy which is disabled for this request" do
    test "is left out" do
      user = register_with_password()
      Example.TenantAllowsCheck.allow([:some_other_tenant])

      assert {:ok, strategies} = applicable(user.email)
      assert strategies == [:password]
    end

    test "is left out for an unknown identity too" do
      Example.TenantAllowsCheck.allow([:some_other_tenant])

      assert {:ok, strategies} =
               applicable("nobody_#{System.unique_integer([:positive])}@example.com")

      assert strategies == [:password]
    end
  end

  defp applicable(email) do
    Example.UserWithTokenRequired
    |> Ash.ActionInput.for_action(:applicable_strategies, %{email: to_string(email)})
    |> Ash.run_action()
  end

  defp register_with_password do
    Example.UserWithTokenRequired
    |> Ash.Changeset.for_create(:register_with_password, %{
      email: "applicable_#{System.unique_integer([:positive])}@example.com",
      password: "initial-password",
      password_confirmation: "initial-password"
    })
    |> Ash.create!()
  end

  defp register_without_password do
    Ash.Seed.seed!(Example.UserWithTokenRequired, %{
      email: "applicable_#{System.unique_integer([:positive])}@example.com"
    })
  end
end
