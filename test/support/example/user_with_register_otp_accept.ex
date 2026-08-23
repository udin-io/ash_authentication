# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule Example.UserWithRegisterOtpAccept do
  @moduledoc """
  OTP with registration enabled, collecting extra fields at registration time
  via `register_action_accept`.
  """
  use Ash.Resource,
    data_layer: AshPostgres.DataLayer,
    extensions: [AshAuthentication],
    domain: Example

  require Logger

  attributes do
    uuid_primary_key :id, writable?: true

    attribute :email, :ci_string, allow_nil?: false, public?: true
    attribute :display_name, :string, allow_nil?: true, public?: true
    attribute :accepted_terms_at, :utc_datetime_usec, allow_nil?: true, public?: true

    create_timestamp :created_at
    update_timestamp :updated_at
  end

  postgres do
    table "user_with_register_otp_accept"
    repo(Example.Repo)
  end

  actions do
    defaults [:read]
  end

  authentication do
    select_for_senders([:email])
    session_identifier(:jti)

    tokens do
      enabled? true
      store_all_tokens? true
      token_resource Example.Token
      signing_secret &Example.User.get_config/2
    end

    strategies do
      otp do
        identity_field :email
        brute_force_strategy({:preparation, Example.TotpNoopPreparation})
        registration_enabled? true
        register_action_accept [:display_name, :accepted_terms_at]

        sender fn user_or_email, otp_code, _opts ->
          email = if is_binary(user_or_email), do: user_or_email, else: user_or_email.email
          Logger.info("OTP request for #{email}, code #{inspect(otp_code)}")
        end
      end

      # Two-step signup: the profile is collected before the code is sent and
      # held with the challenge, so an abandoned signup leaves no row.
      otp :sign_up_code do
        identity_field :email
        brute_force_strategy({:preparation, Example.TotpNoopPreparation})
        registration_enabled? true
        register_action_accept [:display_name, :accepted_terms_at]
        defer_registration_attributes?(true)
        resend_action_name(:resend_sign_up_code)
        consume_on(:success)

        sender fn user_or_email, otp_code, _opts ->
          email = if is_binary(user_or_email), do: user_or_email, else: user_or_email.email
          Logger.info("Sign-up code for #{email}, code #{inspect(otp_code)}")
        end
      end

      # Ceilings on issuance rather than on failure.
      otp :limited_code do
        identity_field :email
        brute_force_strategy({:preparation, Example.TotpNoopPreparation})
        registration_enabled? true

        issuance_limits(identity: {2, {1, :hours}}, client_address: {3, {1, :hours}})

        sender fn user_or_email, otp_code, _opts ->
          email = if is_binary(user_or_email), do: user_or_email, else: user_or_email.email
          Logger.info("Limited code for #{email}, code #{inspect(otp_code)}")
        end
      end
    end
  end

  identities do
    identity :unique_email, [:email]
  end
end
