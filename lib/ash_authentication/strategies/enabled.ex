# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Enabled do
  @moduledoc """
  Resolves a switch which is either a boolean or an `AshAuthentication.Check`.

  Two questions are asked of such a switch, and they have different answers.

  `statically_enabled?/1` is asked at compile time — should the action be built,
  should the route be mounted, is this phase one of the strategy's phases? A
  runtime predicate cannot be evaluated then, so anything other than `false` is
  treated as enabled and the machinery is built.

  `enabled?/3` is asked per request, and is the one the predicate answers.
  """

  require Logger

  @typedoc "A switch which may be decided now or per request."
  @type switch :: boolean | module | {module, keyword}

  @doc """
  Is this switch capable of being enabled at all?

  `false` only for a literal `false`. A runtime predicate has to be built for,
  because whether it will say yes is not knowable until a request arrives.
  """
  @spec statically_enabled?(switch) :: boolean
  def statically_enabled?(false), do: false
  def statically_enabled?(nil), do: false
  def statically_enabled?(_switch), do: true

  @doc """
  Is this switch decided per request rather than at compile time?
  """
  @spec runtime?(switch) :: boolean
  def runtime?(switch) when is_boolean(switch) or is_nil(switch), do: false
  def runtime?(_switch), do: true

  @doc """
  Is this strategy enabled for this request?

  `context` is anything `Ash.Context.to_opts/1` would accept, a keyword list of
  `:actor`/`:tenant`/`:context`, or a map of the same. A check which raises is
  not an answer, so the strategy is refused and the exception logged.
  """
  @spec enabled?(switch, struct, keyword | map) :: boolean
  def enabled?(switch, _strategy, _context) when is_boolean(switch), do: switch
  def enabled?(nil, _strategy, _context), do: false

  def enabled?({module, opts}, strategy, context),
    do: run(module, strategy, check_context(context, opts))

  def enabled?(module, strategy, context) when is_atom(module),
    do: run(module, strategy, check_context(context, []))

  defp run(module, strategy, context) do
    module.enabled?(strategy, context) == true
  rescue
    exception ->
      Logger.error("""
      #{inspect(module)} raised while deciding whether the #{inspect(strategy.name)} \
      strategy is enabled, so the strategy has been refused:

      #{Exception.format(:error, exception, __STACKTRACE__)}
      """)

      false
  end

  defp check_context(context, opts) when is_list(context) do
    %{
      actor: Keyword.get(context, :actor),
      tenant: Keyword.get(context, :tenant),
      context: Keyword.get(context, :context) || %{},
      opts: opts
    }
  end

  defp check_context(context, opts) when is_map(context) do
    %{
      actor: Map.get(context, :actor),
      tenant: Map.get(context, :tenant),
      context: Map.get(context, :source_context) || Map.get(context, :context) || %{},
      opts: opts
    }
  end
end
