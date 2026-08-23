# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.AddOn.LogOutEverywhere.Dsl do
  @moduledoc """
  Defines the Spark DSL entity for this add on.
  """

  alias AshAuthentication.AddOn.LogOutEverywhere

  @doc false
  @spec dsl :: map
  def dsl do
    %Spark.Dsl.Entity{
      name: :log_out_everywhere,
      describe: "Log out everywhere add-on",
      args: [{:optional, :name, :log_out_everywhere}],
      target: LogOutEverywhere,
      schema: [
        name: [
          type: :atom,
          doc: """
          Uniquely identifies the add-on
          """,
          required: true
        ],
        action_name: [
          type: :atom,
          required: false,
          default: :log_out_everywhere,
          doc: """
          The name of the action to generate.
          """
        ],
        argument_name: [
          type: :atom,
          required: false,
          default: :user,
          doc: """
          The name of the user argument to the `:log_out_everywhere` action.
          """
        ],
        include_purposes: [
          type: {:list, :string},
          required: false,
          doc: """
          Limit the list of token purposes for which tokens will be revoked to those in this list, except those in `exclude_token_purposes`.
          """
        ],
        exclude_purposes: [
          type: {:list, :string},
          required: false,
          default: ["revocation"],
          doc: """
          Don't revoke tokens with these purposes when logging a user out everywhere.
          """
        ],
        on_revoke: [
          type: {:or, [{:tuple, [:module, :atom]}, :mfa, {:fun, 1}]},
          required: false,
          doc: """
          A hook invoked with the user once their tokens have been revoked.

          Revoking tokens does not close anything which is already open: in a
          Phoenix application a revoked user keeps their live socket until they
          navigate. This is where you close it.

              log_out_everywhere do
                apply_on_password_change? true
                on_revoke {MyAppWeb.Endpoint, :disconnect_live_sockets}
              end

          Accepts `{module, function}` (called with the user), a full
          `{module, function, extra_args}` (called with the user followed by
          `extra_args`), or a one-argument function.

          A hook which returns `{:error, reason}` fails the action — including
          the password change which triggered it — so a hook whose failure
          should not block anything must swallow its own errors.
          """
        ],
        apply_on_password_change?: [
          type: :boolean,
          default: false,
          required: false,
          doc: """
          Automatically log out all active sessions whenever a password is changed.
          """
        ]
      ]
    }
  end
end
