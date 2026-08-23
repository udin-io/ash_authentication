# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule Example.UserWithOtp do
  @moduledoc false
  use Ash.Resource,
    data_layer: AshPostgres.DataLayer,
    extensions: [AshAuthentication],
    domain: Example

  require Logger

  attributes do
    uuid_primary_key :id, writable?: true

    attribute :email, :ci_string, allow_nil?: false, public?: true

    create_timestamp :created_at
    update_timestamp :updated_at
  end

  postgres do
    table "user_with_otp"
    repo(Example.Repo)
  end

  actions do
    defaults [:read]

    create :create do
      primary? true
      accept [:email]
    end

    # Hand-written sign-in actions so that something can be made to fail *after*
    # the OTP preparation has checked the code — which is the only place
    # `consume_on` is observable.
    read :sign_in_with_consume_verification do
      argument :email, :ci_string, allow_nil?: false
      argument :otp, :string, allow_nil?: false, sensitive?: true
      argument :fail_after_verification, :boolean, allow_nil?: false, default: false

      get? true
      metadata :token, :string, allow_nil?: false

      prepare AshAuthentication.Strategy.Otp.SignInPreparation
      prepare Example.FailAfterOtpPreparation
    end

    read :sign_in_with_consume_success do
      argument :email, :ci_string, allow_nil?: false
      argument :otp, :string, allow_nil?: false, sensitive?: true
      argument :fail_after_verification, :boolean, allow_nil?: false, default: false

      get? true
      metadata :token, :string, allow_nil?: false

      prepare AshAuthentication.Strategy.Otp.SignInPreparation
      prepare Example.FailAfterOtpPreparation
    end
  end

  authentication do
    select_for_senders([:email])
    session_identifier(:jti)

    # Every strategy here takes `:email`, but they are variations on one factor
    # rather than a choice a login screen would offer.
    applicable_strategies?(false)

    tokens do
      enabled? true
      store_all_tokens? true
      token_resource Example.Token
      signing_secret &get_config/2
    end

    strategies do
      otp do
        identity_field :email
        brute_force_strategy({:preparation, Example.TotpNoopPreparation})
        otp_lifetime {10, :minutes}
        otp_length 6
        otp_characters :unambiguous_uppercase

        sender fn user, otp_code, _opts ->
          Logger.info("OTP request for #{user.email}, code #{inspect(otp_code)}")
        end
      end

      # A second, independently namespaced code channel which cannot be
      # exchanged for a session — only checked.
      otp :code_only do
        identity_field :email
        brute_force_strategy({:preparation, Example.TotpNoopPreparation})
        sign_in_enabled? false

        sender fn user, otp_code, _opts ->
          Logger.info("Code-only request for #{user.email}, code #{inspect(otp_code)}")
        end
      end

      otp :consume_verification do
        identity_field :email
        brute_force_strategy({:preparation, Example.TotpNoopPreparation})
        error_messages(invalid_code: "That code is wrong or has expired.")

        sender fn user, otp_code, _opts ->
          Logger.info("Verification-consume request for #{user.email}, code #{inspect(otp_code)}")
        end
      end

      # `sign_in_enabled?` decided per request rather than at compile time.
      otp :tenant_gated do
        identity_field :email
        brute_force_strategy({:preparation, Example.TotpNoopPreparation})
        sign_in_enabled?({Example.TenantAllowsCheck, []})

        sender fn user, otp_code, _opts ->
          Logger.info("Tenant-gated request for #{user.email}, code #{inspect(otp_code)}")
        end
      end

      otp :consume_success do
        identity_field :email
        brute_force_strategy({:preparation, Example.TotpNoopPreparation})
        consume_on(:success)

        sender fn user, otp_code, _opts ->
          Logger.info("Success-consume request for #{user.email}, code #{inspect(otp_code)}")
        end
      end
    end
  end

  identities do
    identity :unique_email, [:email]
  end

  def get_config(path, _resource) do
    value =
      :ash_authentication
      |> Application.get_all_env()
      |> get_in(path)

    {:ok, value}
  end
end
