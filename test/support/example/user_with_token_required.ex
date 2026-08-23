# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule Example.UserWithTokenRequired do
  @moduledoc false
  use Ash.Resource,
    data_layer: AshPostgres.DataLayer,
    extensions: [AshAuthentication],
    domain: Example

  require Logger

  @type t :: %__MODULE__{
          id: Ecto.UUID.t(),
          email: String.t(),
          hashed_password: String.t(),
          created_at: DateTime.t(),
          updated_at: DateTime.t()
        }

  attributes do
    uuid_primary_key :id, writable?: true
    attribute :email, :ci_string, allow_nil?: false, public?: true
    attribute :hashed_password, :string, allow_nil?: true, sensitive?: true, public?: false
    create_timestamp :created_at
    update_timestamp :updated_at
  end

  authentication do
    tokens do
      enabled? true
      store_all_tokens? true
      require_token_presence_for_authentication? true
      token_resource Example.Token
      signing_secret &get_config/2
    end

    add_ons do
      log_out_everywhere do
        apply_on_password_change?(true)
      end
    end

    strategies do
      # A second factor on the same identity field, so that
      # `applicable_strategies` has something to decide between.
      otp :sign_in_code do
        identity_field :email
        brute_force_strategy({:preparation, Example.TotpNoopPreparation})
        sign_in_enabled?({Example.TenantAllowsCheck, []})

        sender fn user, otp_code, _opts ->
          Logger.debug("Sign in code for #{user.email}, code #{inspect(otp_code)}")
        end
      end

      # A reset typed into a box rather than clicked in a link.
      password :code_reset do
        identity_field :email
        registration_enabled? false
        sign_in_enabled? false
        # Without this the default `sign_in_tokens_enabled? true` would demand a
        # sign-in route this reset-only strategy has no use for.
        sign_in_tokens_enabled? false

        resettable do
          mode(:code)
          code_length 6
          code_lifetime({10, :minutes})
          sign_in_after_reset?(false)

          sender fn user_or_email, code, _opts ->
            email = if is_binary(user_or_email), do: user_or_email, else: user_or_email.email
            Logger.debug("Password reset code for #{email}, code #{inspect(code)}")
          end
        end
      end

      password do
        identity_field :email

        error_messages(
          unknown_identity: "Invalid email or password.",
          invalid_password: "Invalid email or password."
        )

        resettable do
          sender fn user, token, _opts ->
            Logger.debug(
              "Password reset request for user #{user.username}, token #{inspect(token)}"
            )
          end
        end
      end
    end
  end

  actions do
    defaults [:create, :read, :update, :destroy]

    update :update_email_atomic do
      require_atomic? true
      accept [:email]
    end

    update :update_email_nonatomic do
      require_atomic? false
      accept [:email]
    end
  end

  calculations do
    calculate :dummy_calc, :string, expr("dummy")
  end

  identities do
    identity :email, [:email]
  end

  postgres do
    table "user_with_token_required"
    repo(Example.Repo)
  end

  def get_config(path, _resource) do
    value =
      :ash_authentication
      |> Application.get_all_env()
      |> get_in(path)

    {:ok, value}
  end
end
