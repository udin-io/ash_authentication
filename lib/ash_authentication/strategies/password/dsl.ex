# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Password.Dsl do
  @moduledoc """
  Defines the Spark DSL entity for this strategy.
  """

  alias AshAuthentication.Strategy.Password
  alias Spark.Dsl.Entity

  @default_token_lifetime_days 3

  @doc false
  @spec dsl :: map
  def dsl do
    %Entity{
      name: :password,
      describe: """
      Strategy for authenticating using local resources as the source of truth.
      """,
      examples: [
        """
        password :password do
          identity_field :email
          hashed_password_field :hashed_password
          hash_provider AshAuthentication.BcryptProvider
          confirmation_required? true
        end
        """
      ],
      args: [{:optional, :name, :password}],
      hide: [:name],
      target: Password,
      no_depend_modules: [:hash_provider],
      singleton_entity_keys: [:resettable],
      schema: [
        name: [
          type: :atom,
          doc: """
          Uniquely identifies the strategy.
          """,
          required: true
        ],
        identity_field: [
          type: :atom,
          doc:
            "The name of the attribute which uniquely identifies the user, usually something like `username` or `email_address`.",
          default: :username
        ],
        hashed_password_field: [
          type: :atom,
          doc:
            "The name of the attribute within which to store the user's password once it has been hashed.",
          default: :hashed_password
        ],
        hash_provider: [
          type: {:behaviour, AshAuthentication.HashProvider},
          doc:
            "A module which implements the `AshAuthentication.HashProvider` behaviour, to provide cryptographic hashing of passwords.",
          default: AshAuthentication.BcryptProvider
        ],
        confirmation_required?: [
          type: :boolean,
          required: false,
          doc:
            "Whether a password confirmation field is required when registering or changing passwords.",
          default: true
        ],
        register_action_accept: [
          type: {:list, :atom},
          default: [],
          doc: "A list of additional fields to be accepted in the register action."
        ],
        password_field: [
          type: :atom,
          doc:
            "The name of the argument used to collect the user's password in plaintext when registering, checking or changing passwords.",
          default: :password
        ],
        password_confirmation_field: [
          type: :atom,
          doc: """
          The name of the argument used to confirm the user's password in plaintext when registering or changing passwords.
          """,
          default: :password_confirmation
        ],
        register_action_name: [
          type: :atom,
          doc:
            "The name to use for the register action. Defaults to `register_with_<strategy_name>`",
          required: false
        ],
        registration_enabled?: [
          type: :boolean,
          doc:
            "If you do not want new users to be able to register using this strategy, set this to false.",
          required: false,
          default: true
        ],
        sign_in_action_name: [
          type: :atom,
          doc:
            "The name to use for the sign in action. Defaults to `sign_in_with_<strategy_name>`",
          required: false
        ],
        sign_in_enabled?: [
          type:
            {:or,
             [
               :boolean,
               {:behaviour, AshAuthentication.Check},
               {:tuple, [{:behaviour, AshAuthentication.Check}, :keyword_list]}
             ]},
          doc: """
          Whether a credential can be exchanged for a session.

          `false` generates neither the sign in action nor its
          `POST /auth/<subject>/<strategy>/sign_in` route.
          `sign_in_tokens_enabled?` is unaffected, so a resource can still
          exchange a short-lived sign in token for a session.

          Also accepts an `AshAuthentication.Check` — a module, or
          `{module, opts}` — evaluated per request with the actor, tenant and
          context, for an application whose tenants (or plans, or cohorts) differ
          in which factors are permitted. The action and route are generated, but
          the action refuses and the route answers `404` for a request the check
          says no to.
          """,
          required: false,
          default: true
        ],
        sign_in_tokens_enabled?: [
          type: :boolean,
          doc:
            "Whether or not to support generating short lived sign in tokens. Requires the resource to have tokens enabled. Independent of `sign_in_enabled?`.",
          required: false,
          default: true
        ],
        sign_in_token_lifetime: [
          type:
            {:or,
             [
               :pos_integer,
               {:tuple, [:pos_integer, {:in, [:days, :hours, :minutes, :seconds]}]}
             ]},
          default: {60, :seconds},
          doc:
            "A lifetime for which a generated sign in token will be valid, if `sign_in_tokens_enabled?`. Unit defaults to `:seconds`."
        ],
        sign_in_with_token_action_name: [
          type: :atom,
          doc: "The name to use for the sign in action.",
          required: false,
          default: :sign_in_with_token
        ],
        error_messages:
          AshAuthentication.Strategy.ErrorMessages.option([
            :unknown_identity,
            :invalid_password,
            :not_confirmed
          ]),
        require_confirmed_with: [
          type: {:or, [:atom, nil]},
          required: false,
          doc:
            "The field that must be non-nil for a user to be allowed to log in. If unset or nil, no confirmation check will be enforced.",
          default: nil
        ],
        brute_force_strategy: [
          type:
            {:or,
             [
               {:literal, nil},
               {:tuple, [{:literal, :audit_log}, :atom]},
               {:tuple, [{:literal, :preparation}, {:behaviour, Ash.Resource.Preparation}]}
             ]},
          doc:
            "How to mitigate brute-force attempts against sign-in and password reset requests. Set to `{:audit_log, :audit_log_name}` to count recent failures by identity via the audit log add-on, or `{:preparation, MyModule}` to plug in a custom preparation. Defaults to `nil` (no protection).",
          default: nil,
          required: false
        ],
        audit_log_window: [
          type:
            {:or,
             [
               :pos_integer,
               {:tuple, [:pos_integer, {:in, [:days, :hours, :minutes, :seconds]}]}
             ]},
          doc:
            "Time window for counting failed attempts when using the `{:audit_log, ...}` brute force strategy. If no unit is provided, then `minutes` is assumed. Defaults to 5 minutes.",
          required: false,
          default: {5, :minutes}
        ],
        audit_log_max_failures: [
          type: :pos_integer,
          doc:
            "Maximum allowed failures within the window before blocking when using the `{:audit_log, ...}` brute force strategy. Defaults to 5.",
          required: false,
          default: 5
        ]
      ],
      entities: [
        resettable: [
          %Entity{
            name: :resettable,
            describe: "Configure password reset options for the resource",
            target: Password.Resettable,
            no_depend_modules: [:sender],
            schema: [
              token_lifetime: [
                type:
                  {:or,
                   [
                     :pos_integer,
                     {:tuple, [:pos_integer, {:in, [:days, :hours, :minutes, :seconds]}]}
                   ]},
                doc:
                  "How long should the reset token be valid.  If no unit is provided `:hours` is assumed.",
                default: {@default_token_lifetime_days, :days}
              ],
              request_password_reset_action_name: [
                type: :atom,
                doc:
                  "The name to use for the action which generates a password reset token. Defaults to `request_password_reset_with_<strategy_name>`.",
                required: false
              ],
              password_reset_action_name: [
                type: :atom,
                doc:
                  "The name to use for the action which actually resets the user's password. Defaults to `password_reset_with_<strategy_name>`.",
                required: false
              ],
              sender: [
                type:
                  {:spark_function_behaviour, AshAuthentication.Sender,
                   {AshAuthentication.SenderFunction, 3}},
                doc: "The sender to use when sending password reset instructions.",
                required: true
              ],
              mode: [
                type: {:in, [:token, :code]},
                default: :token,
                required: false,
                doc: """
                What gets sent to the user.

                - `:token` (the default) mints a JWT and gives it to the sender to
                  put in a link.
                - `:code` sends a short one-time code, and the reset action takes
                  a `challenge_id` and that code instead of a token. On a
                  phone-first product the reset is six digits typed into a box —
                  the same reason `magic_link` is not an OTP.

                In `:code` mode the request action answers `{:ok, challenge}`
                rather than `:ok`, and the sender is given the code rather than a
                token.
                """
              ],
              code_length: [
                type: :pos_integer,
                default: 6,
                required: false,
                doc: "The length of the code sent in `mode :code`."
              ],
              code_characters: [
                type:
                  {:in,
                   [
                     :unambiguous_uppercase,
                     :unambiguous_alphanumeric,
                     :digits_only,
                     :uppercase_letters_only
                   ]},
                default: :digits_only,
                required: false,
                doc: """
                The character set for the code sent in `mode :code`.

                Defaults to `:digits_only`, because a reset code is typically read
                off a phone and typed into a numeric field. See
                `AshAuthentication.Strategy.Otp` for the other sets.
                """
              ],
              code_lifetime: [
                type:
                  {:or,
                   [
                     :pos_integer,
                     {:tuple, [:pos_integer, {:in, [:days, :hours, :minutes, :seconds]}]}
                   ]},
                default: {10, :minutes},
                required: false,
                doc: """
                How long the code sent in `mode :code` is valid. If no unit is
                given, `:minutes` is assumed — a code typed into a box is not a
                link kept in an inbox, and `token_lifetime` is far too long for it.
                """
              ],
              sign_in_after_reset?: [
                type: :boolean,
                default: true,
                required: false,
                doc: """
                Whether completing a reset also signs the user in.

                A reset has always been implicitly a sign-in. Set to `false` and
                no token is minted: the user is returned to the sign-in screen to
                use the password they have just chosen, which is what an
                application wanting to prove the new password works asks for.
                """
              ],
              issuance_limits: [
                type: :keyword_list,
                default: [],
                required: false,
                doc: """
                Ceilings on how many reset codes may be issued, in `mode :code`.

                Takes the same shape as `issuance_limits` on the OTP strategy,
                and is counted from the same challenge store:

                    issuance_limits [identity: {5, {1, :hour}}, client_address: {20, {1, :hour}}]
                """
              ]
            ]
          }
        ]
      ]
    }
  end
end
