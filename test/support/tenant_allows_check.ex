# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule Example.TenantAllowsCheck do
  @moduledoc """
  A runtime strategy-enablement check driven from the test.

  Stands in for the per-tenant (or per-plan, or per-cohort) configuration lookup
  an application would do — the point being that the answer is not knowable when
  the resource is compiled.
  """
  use AshAuthentication.Check

  @doc "Permit only these tenants to use the strategy. `:all` permits everything."
  @spec allow(:all | [term]) :: :ok
  def allow(tenants), do: :persistent_term.put({__MODULE__, :allowed}, tenants)

  @doc false
  @spec reset() :: :ok
  def reset, do: allow(:all)

  @doc false
  @impl true
  def enabled?(_strategy, context) do
    case :persistent_term.get({__MODULE__, :allowed}, :all) do
      :all -> true
      tenants -> context.tenant in tenants
    end
  end
end

defmodule Example.RaisingCheck do
  @moduledoc "A check which raises, to prove that an exception is not an answer."
  use AshAuthentication.Check

  @doc false
  @impl true
  def enabled?(_strategy, _context), do: raise("no idea")
end
