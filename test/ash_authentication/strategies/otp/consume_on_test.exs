# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.ConsumeOnTest do
  @moduledoc false
  # Not `async: true`: the sender reports the code through the logger and
  # `capture_log/1` captures globally.
  use DataCase, async: false

  import ExUnit.CaptureLog

  alias AshAuthentication.{Info, Strategy}

  describe "consume_on: :verification (the default)" do
    test "defaults to :verification" do
      assert Info.strategy!(Example.UserWithOtp, :otp).consume_on == :verification
    end

    test "a code is spent even when the step it belongs to fails" do
      strategy = Info.strategy!(Example.UserWithOtp, :consume_verification)
      %{email: email, code: code} = request_code(strategy, "Verification-consume request")

      assert {:error, _} =
               Strategy.action(
                 strategy,
                 :sign_in,
                 %{"email" => email, "otp" => code, "fail_after_verification" => true},
                 []
               )

      # The code was spent by the check, so the retry the user was told to make
      # cannot succeed.
      assert {:error, _} =
               Strategy.action(strategy, :sign_in, %{"email" => email, "otp" => code}, [])
    end
  end

  describe "consume_on: :success" do
    setup do
      %{strategy: Info.strategy!(Example.UserWithOtp, :consume_success)}
    end

    test "the option is read from the DSL", %{strategy: strategy} do
      assert strategy.consume_on == :success
    end

    test "a code survives a step which fails after verification", %{strategy: strategy} do
      %{email: email, code: code} = request_code(strategy, "Success-consume request")

      assert {:error, _} =
               Strategy.action(
                 strategy,
                 :sign_in,
                 %{"email" => email, "otp" => code, "fail_after_verification" => true},
                 []
               )

      assert {:ok, user} =
               Strategy.action(strategy, :sign_in, %{"email" => email, "otp" => code}, [])

      assert to_string(user.email) == email
    end

    test "a code is still spent once the step succeeds", %{strategy: strategy} do
      %{email: email, code: code} = request_code(strategy, "Success-consume request")

      assert {:ok, user} =
               Strategy.action(strategy, :sign_in, %{"email" => email, "otp" => code}, [])

      assert user.__metadata__.token
      refute Map.has_key?(user.__metadata__, :otp_pending_consumption)

      assert {:error, _} =
               Strategy.action(strategy, :sign_in, %{"email" => email, "otp" => code}, [])
    end

    test "a wrong guess still fails", %{strategy: strategy} do
      %{email: email} = request_code(strategy, "Success-consume request")

      assert {:error, _} =
               Strategy.action(strategy, :sign_in, %{"email" => email, "otp" => "NOPE12"}, [])
    end
  end

  defp request_code(strategy, log_prefix) do
    user =
      Example.UserWithOtp
      |> Ash.Changeset.for_create(:create, %{
        email: "consume_on_#{System.unique_integer([:positive])}@example.com"
      })
      |> Ash.create!()

    email = to_string(user.email)

    code =
      capture_log(fn ->
        assert :ok = Strategy.action(strategy, :request, %{"email" => email}, [])
      end)
      |> extract_code("#{log_prefix} for #{email}")

    %{email: email, code: code}
  end

  defp extract_code(log, prefix) do
    [[_, code]] = Regex.scan(~r/#{Regex.escape(prefix)}, code "([^"]+)"/, log)
    code
  end
end
