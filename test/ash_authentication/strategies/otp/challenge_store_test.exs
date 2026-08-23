# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.ChallengeStoreTest do
  @moduledoc false
  # Not `async: true`: the senders report the code through the logger, and
  # `capture_log/1` captures globally.
  use DataCase, async: false

  import ExUnit.CaptureLog

  alias AshAuthentication.{Info, Strategy}
  alias AshAuthentication.Strategy.Otp.Challenge

  require Ash.Query

  @resource Example.UserWithRegisterOtpAccept

  describe "two-step registration with a deferred payload" do
    setup do
      %{strategy: Info.strategy!(@resource, :sign_up_code)}
    end

    test "step one writes nothing but the challenge", %{strategy: strategy} do
      email = unique_email()

      {{:ok, challenge}, _code} = request(strategy, email, %{"display_name" => "Nour"})

      assert %Challenge{} = challenge
      assert challenge.identity == email
      assert challenge.strategy == :sign_up_code
      assert is_binary(challenge.id)

      refute user(email)
    end

    test "step two creates the record from what step one carried", %{strategy: strategy} do
      email = unique_email()
      accepted_at = DateTime.utc_now()

      {{:ok, challenge}, code} =
        request(strategy, email, %{
          "display_name" => "Nour",
          "accepted_terms_at" => accepted_at
        })

      assert {:ok, user} = complete(strategy, challenge.id, code)

      assert to_string(user.email) == email
      assert user.display_name == "Nour"
      assert user.accepted_terms_at
      assert is_binary(user.__metadata__.token)
    end

    test "the completion cannot be replayed", %{strategy: strategy} do
      email = unique_email()
      {{:ok, challenge}, code} = request(strategy, email, %{"display_name" => "Nour"})

      assert {:ok, _} = complete(strategy, challenge.id, code)
      assert {:error, _} = complete(strategy, challenge.id, code)
    end

    test "a wrong code creates nothing", %{strategy: strategy} do
      email = unique_email()
      {{:ok, challenge}, _code} = request(strategy, email, %{"display_name" => "Nour"})

      assert {:error, _} = complete(strategy, challenge.id, "NOPE12")
      refute user(email)
    end

    test "a code cannot be spent against another identity's challenge", %{strategy: strategy} do
      {{:ok, _first}, first_code} = request(strategy, unique_email(), %{"display_name" => "One"})

      second = unique_email()
      {{:ok, challenge}, _} = request(strategy, second, %{"display_name" => "Two"})

      assert {:error, _} = complete(strategy, challenge.id, first_code)
      refute user(second)
    end

    test "an unknown challenge id is refused", %{strategy: strategy} do
      assert {:error, _} = complete(strategy, "not-a-challenge", "ABCDEF")
    end

    test "the deferred fields are arguments on the request action", %{strategy: strategy} do
      action = Ash.Resource.Info.action(strategy.resource, strategy.request_action_name)
      names = Enum.map(action.arguments, & &1.name)

      assert :display_name in names
      assert :accepted_terms_at in names
    end
  end

  describe "resend" do
    setup do
      %{strategy: Info.strategy!(@resource, :sign_up_code)}
    end

    test "issues a fresh code and retires the one it supersedes", %{strategy: strategy} do
      email = unique_email()
      {{:ok, first}, first_code} = request(strategy, email, %{"display_name" => "Nour"})

      {{:ok, second}, second_code} = resend(strategy, first.id)

      refute second.id == first.id
      refute second_code == first_code

      assert {:error, _} = complete(strategy, first.id, first_code)
      assert {:ok, user} = complete(strategy, second.id, second_code)
      assert user.display_name == "Nour"
    end

    test "a resent challenge carries the original payload", %{strategy: strategy} do
      {{:ok, first}, _} = request(strategy, unique_email(), %{"display_name" => "Nour"})
      {{:ok, second}, _} = resend(strategy, first.id)

      assert second.payload["display_name"] == "Nour"
    end

    test "an unknown challenge is refused", %{strategy: strategy} do
      assert {:error, _} = Strategy.action(strategy, :resend, %{"challenge_id" => "nope"}, [])
    end

    test "the action and route only exist where they are asked for", %{strategy: strategy} do
      assert :resend in Strategy.actions(strategy)
      assert Enum.any?(Strategy.routes(strategy), &match?({_, :resend}, &1))

      plain = Info.strategy!(@resource, :otp)
      refute :resend in Strategy.actions(plain)
      refute Enum.any?(Strategy.routes(plain), &match?({_, :resend}, &1))
    end
  end

  describe "issuance limits" do
    setup do
      %{strategy: Info.strategy!(@resource, :limited_code)}
    end

    test "an identity may only be sent so many codes", %{strategy: strategy} do
      email = unique_email()

      assert {{:ok, _}, _} = request(strategy, email)
      assert {{:ok, _}, _} = request(strategy, email)
      assert {{:error, _}, _} = request(strategy, email)
    end

    test "a different identity is unaffected", %{strategy: strategy} do
      first = unique_email()
      assert {{:ok, _}, _} = request(strategy, first)
      assert {{:ok, _}, _} = request(strategy, first)
      assert {{:error, _}, _} = request(strategy, first)

      assert {{:ok, _}, _} = request(strategy, unique_email())
    end

    test "an address ceiling catches what per-identity ceilings cannot", %{strategy: strategy} do
      address = "203.0.113.#{System.unique_integer([:positive])}"
      opts = [context: %{ash_authentication_request: %{remote_ip: address}}]

      # Each identity is individually under its limit; the address is not.
      for _ <- 1..3 do
        assert {{:ok, _}, _} = request(strategy, unique_email(), %{}, opts)
      end

      assert {{:error, _}, _} = request(strategy, unique_email(), %{}, opts)
    end

    test "a request which carries no address is not counted against one", %{strategy: strategy} do
      for _ <- 1..5 do
        assert {{:ok, _}, _} = request(strategy, unique_email())
      end
    end
  end

  describe "a strategy which keeps no challenges" do
    test "still answers `:ok` from request" do
      strategy = Info.strategy!(@resource, :otp)
      {result, _code} = request(strategy, unique_email())
      assert result == :ok
    end
  end

  defp request(strategy, email, extra \\ %{}, opts \\ []) do
    run(fn ->
      Strategy.action(strategy, :request, Map.merge(%{"email" => email}, extra), opts)
    end)
  end

  defp resend(strategy, challenge_id) do
    run(fn -> Strategy.action(strategy, :resend, %{"challenge_id" => challenge_id}, []) end)
  end

  defp complete(strategy, challenge_id, code) do
    Strategy.action(strategy, :complete, %{"challenge_id" => challenge_id, "otp" => code}, [])
  end

  # Runs `fun` while capturing the log the sender writes the code to, and returns
  # both the action's result and the code that was delivered (if any).
  defp run(fun) do
    parent = self()

    log = capture_log(fn -> send(parent, {:result, fun.()}) end)

    receive do
      {:result, result} -> {result, extract_code(log)}
    after
      0 -> flunk("action did not run")
    end
  end

  defp extract_code(log) do
    case Regex.scan(~r/code "([^"]+)"/, log) do
      [] -> nil
      matches -> matches |> List.last() |> List.last()
    end
  end

  defp unique_email, do: "challenge_#{System.unique_integer([:positive])}@example.com"

  defp user(email) do
    @resource
    |> Ash.Query.filter(email == ^email)
    |> Ash.read_one!(authorize?: false)
  end
end
