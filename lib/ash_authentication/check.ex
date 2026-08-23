# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Check do
  @moduledoc """
  A predicate answering whether a strategy is available for this request.

  Switches like `sign_in_enabled?` are compile-time booleans, which is the right
  answer when the answer is the same for everybody. An application whose tenants
  — or plans, or user cohorts — differ in which factors are permitted cannot say
  that with a boolean, so it wraps the generated action in one of its own, which
  also leaves the strategy's HTTP route open behind the wrapper.

  Those switches additionally accept a module implementing this behaviour, or
  `{module, opts}`, evaluated per request:

  ```elixir
  password :password do
    identity_field :phone
    sign_in_enabled? {MyApp.Checks.TenantAllowsPasswords, []}
  end
  ```

  ```elixir
  defmodule MyApp.Checks.TenantAllowsPasswords do
    use AshAuthentication.Check

    @impl true
    def enabled?(_strategy, context) do
      MyApp.Configuration.auth_mode!(tenant: context.tenant) == :password
    end
  end
  ```

  When the check answers `false` the generated action refuses and the strategy's
  route responds `404`, with no application code in the path.

  ## The context

  The second argument is a map carrying:

  - `:actor` — the actor for this request, or `nil`.
  - `:tenant` — the tenant for this request, or `nil`.
  - `:context` — the Ash context for this request.
  - `:opts` — the options given alongside the module, if any.

  A check is called on every request the switch guards, including the HTTP route
  before it dispatches, so it should be cheap. It must not raise: an exception
  from a check is not an answer, and the strategy is refused.
  """

  @doc """
  Is this strategy available for this request?
  """
  @callback enabled?(strategy :: struct, context :: map) :: boolean

  @doc false
  defmacro __using__(_opts) do
    quote do
      @behaviour AshAuthentication.Check
    end
  end
end
