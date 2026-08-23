# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.ChallengeStore do
  @moduledoc """
  The OTP ledger, as a first-class challenge store.

  Until now a delivered code was a single row in the token resource whose `jti`
  was a hash of the strategy, the identity and the code itself. That is enough to
  answer "is this code valid for this identity", which is all a one-step sign-in
  needs. It cannot answer anything else: it is not addressable except by
  presenting the code, it carries nothing alongside the code, it does not know
  what the code was *for*, and it cannot be counted by anything but the identity
  baked into its hash. Applications which need any of that — a signup that
  collects a profile before sending a code, a reset typed into a box, a resend
  button, an issuance ceiling — end up building their own store beside this one.

  A challenge is a second row in the same token resource, with purpose
  `"otp_challenge"`, whose `jti` is a random id. That id is what the caller is
  given and what it names the challenge by later. Alongside it the row records:

  - the strategy and the challenge's purpose, so codes for different flows can
    never be confused for one another;
  - the identity it was sent to and the tenant it was issued in;
  - the client address it was requested from, for counting issuance;
  - the `jti` of the code row it corresponds to, which is how a code presented
    with a challenge id is recognised;
  - an optional payload — the attributes a two-step registration collected
    before the code was sent, held here so nothing is written until the code
    comes back.

  The code row itself is unchanged, so a strategy which uses none of this
  behaves exactly as it did.

  ## Why the code is not stored

  The row keeps the `jti` of the code row, which is a SHA-256 of the strategy,
  the identity, the tenant and the code. Recognising a submitted code means
  recomputing that hash and comparing, so the store never holds anything that
  could be replayed if it were read, and comparison is constant-time.

  ## Expiry

  Challenges expire with the code they belong to and are removed by the token
  resource's own expunger, so the store needs no sweeping of its own.
  """

  alias Ash.Query

  alias AshAuthentication.{
    Info,
    Jwt,
    Strategy.Otp,
    Strategy.Otp.Challenge,
    TokenResource
  }

  require Ash.Query
  import Ash.Expr

  @purpose "otp_challenge"

  @doc "The token purpose under which challenges are stored."
  @spec purpose() :: String.t()
  def purpose, do: @purpose

  @doc """
  Does this strategy keep challenges?

  Derived from what the strategy asks for rather than configured separately: a
  strategy which defers registration attributes, offers a resend, or limits
  issuance needs a challenge to hang those off, and one which does none of them
  does not.

  A *derived* channel — one standing for something other than an OTP strategy, as
  a `mode :code` password reset does — exists only because a challenge was needed,
  and so always keeps one.
  """
  @spec active?(Otp.t()) :: boolean
  def active?(strategy) do
    strategy.provider != :otp or
      strategy.defer_registration_attributes? or
      Otp.resend_enabled?(strategy) or
      strategy.issuance_limits != []
  end

  @doc """
  Record a challenge for a code which has just been issued.

  `code_jti` is the `jti` of the code row, which is what a submitted code is
  recognised against later.
  """
  @spec issue(Otp.t(), keyword, keyword, map) :: {:ok, Challenge.t()} | {:error, any}
  def issue(strategy, attrs, context_opts, context \\ %{}) do
    identity = Keyword.fetch!(attrs, :identity)
    code_jti = Keyword.fetch!(attrs, :code_jti)
    payload = Keyword.get(attrs, :payload) || %{}
    id = generate_id()
    expires_at = expires_at(strategy)

    extra_data = %{
      "strategy" => to_string(strategy.name),
      "challenge_purpose" => challenge_purpose(strategy),
      "identity" => to_string(identity),
      "tenant" => tenant_string(strategy, Keyword.get(context_opts, :tenant)),
      "client_address" => Keyword.get(attrs, :client_address),
      "code_jti" => code_jti,
      "payload" => stringify(payload)
    }

    with {:ok, token, _claims} <-
           Jwt.token_for_resource(
             strategy.resource,
             %{"jti" => id, "act" => to_string(strategy.request_action_name)},
             Keyword.merge(context_opts, token_lifetime: strategy.otp_lifetime, purpose: @purpose),
             context
           ),
         :ok <- store(strategy, token, extra_data, context_opts) do
      {:ok,
       %Challenge{
         id: id,
         strategy: strategy.name,
         purpose: challenge_purpose(strategy),
         identity: to_string(identity),
         expires_at: expires_at,
         payload: payload
       }}
    end
  end

  @doc """
  The challenge with this id, if it is this strategy's and still live.

  A challenge belonging to another strategy is not found, so a code minted for
  one flow cannot be spent on another even by naming its id.

  A challenge is dead once the code row it names has been revoked — which is what
  happens when it is spent and when a resend supersedes it. The challenge row
  itself is deliberately left alone, because it is also the record that issuance
  is counted from: retiring it by rewriting it would quietly reset every ceiling
  in `issuance_limits`.
  """
  @spec fetch(Otp.t(), String.t(), keyword) :: {:ok, map} | :error
  def fetch(strategy, id, context_opts) when is_binary(id) do
    token_resource = Info.authentication_tokens_token_resource!(strategy.resource)

    with {:ok, [row | _]} <- get_row(token_resource, id, context_opts),
         %{"strategy" => name, "challenge_purpose" => purpose} <- row.extra_data,
         true <- name == to_string(strategy.name),
         true <- purpose == challenge_purpose(strategy),
         code_jti when is_binary(code_jti) <- Map.get(row.extra_data, "code_jti"),
         false <- TokenResource.Actions.jti_revoked?(token_resource, code_jti, context_opts) do
      {:ok, row.extra_data}
    else
      _ -> :error
    end
  end

  def fetch(_strategy, _id, _context_opts), do: :error

  @doc """
  Turn a stored challenge row back into the struct its issuer was given.
  """
  @spec to_struct(Otp.t(), String.t(), map, DateTime.t() | nil) :: Challenge.t()
  def to_struct(strategy, id, extra_data, expires_at \\ nil) do
    %Challenge{
      id: id,
      strategy: strategy.name,
      purpose: Map.get(extra_data, "challenge_purpose"),
      identity: Map.get(extra_data, "identity"),
      expires_at: expires_at,
      payload: Map.get(extra_data, "payload") || %{}
    }
  end

  @doc """
  Is this the code this challenge was issued for?

  Recomputes the code row's `jti` from the submitted code and compares it, in
  constant time, with the one the challenge recorded.
  """
  @spec code_matches?(Otp.t(), map, String.t(), keyword) :: boolean
  def code_matches?(strategy, challenge, code, context_opts) when is_binary(code) do
    expected = Map.get(challenge, "code_jti")

    actual =
      Otp.compute_deterministic_jti_for_identity(
        strategy,
        Map.get(challenge, "identity"),
        Otp.normalize_otp(strategy, code),
        Keyword.get(context_opts, :tenant)
      )

    is_binary(expected) and Plug.Crypto.secure_compare(expected, actual)
  end

  def code_matches?(_strategy, _challenge, _code, _context_opts), do: false

  @doc """
  Retire a challenge, by revoking the code it was issued for.

  Used when a challenge is spent and when a resend supersedes it. Revoking the
  code row is what stops the code working, and — because a challenge is only live
  while its code is — it is also what stops the challenge id being presented
  again. The challenge row survives until it expires so that `issuance_limits`
  still has a record of the code having been sent.
  """
  @spec retire(Otp.t(), String.t(), map, keyword) :: :ok
  def retire(strategy, _id, challenge, context_opts) do
    token_resource = Info.authentication_tokens_token_resource!(strategy.resource)
    subject = to_string(Info.authentication_subject_name!(strategy.resource))

    revoke(token_resource, Map.get(challenge, "code_jti"), subject, context_opts)

    :ok
  end

  @doc """
  Retire every live challenge this strategy has issued to an identity.

  This is what makes issuing a code retire its predecessors rather than leaving
  two live codes for one identity — the expectation an auditor has, and the one
  `single_use_token?` does not meet on its own, because it only retires a code
  once it is *spent*.

  Scoped to the tenant the challenges were issued in, since on a multitenant
  resource the same identity value names a different user in each.
  """
  @spec retire_all_for_identity(Otp.t(), String.t(), keyword) :: :ok
  def retire_all_for_identity(strategy, identity, context_opts) do
    token_resource = Info.authentication_tokens_token_resource!(strategy.resource)

    strategy
    |> live_challenges_query(token_resource, identity, context_opts)
    |> Ash.read(read_opts(context_opts, token_resource))
    |> case do
      {:ok, rows} ->
        Enum.each(rows, &retire(strategy, &1.jti, &1.extra_data, context_opts))
        :ok

      _ ->
        :ok
    end
  end

  @doc """
  How many challenges this strategy has issued along a dimension since a moment.

  `:identity` is counted within the tenant the request is being made in, because
  a ceiling that let one tenant's traffic consume another's would be a way to
  lock strangers out. `:client_address` is counted across every tenant, because
  an address ceiling that resets per tenant is not a ceiling — an attacker
  holding a list of identities would simply spread the requests.
  """
  @spec count_since(Otp.t(), :identity | :client_address, String.t() | nil, DateTime.t(), keyword) ::
          non_neg_integer
  def count_since(_strategy, _dimension, nil, _since, _context_opts), do: 0

  def count_since(strategy, dimension, value, since, context_opts) do
    token_resource = Info.authentication_tokens_token_resource!(strategy.resource)
    created_at = created_at_field(token_resource)
    value = to_string(value)

    token_resource
    |> base_query(strategy)
    |> then(fn query ->
      case dimension do
        :identity ->
          tenant = tenant_string(strategy, Keyword.get(context_opts, :tenant))

          query
          |> Query.filter(expr(extra_data["identity"] == ^value))
          |> Query.filter(expr(extra_data["tenant"] == ^tenant))

        :client_address ->
          Query.filter(query, expr(extra_data["client_address"] == ^value))
      end
    end)
    |> Query.filter(expr(^ref(created_at) >= ^since))
    |> Ash.count(read_opts(context_opts, token_resource))
    |> case do
      {:ok, count} -> count
      _ -> 0
    end
  end

  @doc """
  The client address for this request, as the audit log records it.

  Read from the same place `AshAuthentication.AddOn.AuditLog.Auditor` reads it —
  the request context the dispatcher already sets — so no new plumbing is needed
  at the call site, and a request that arrives without one (from a background
  job, say) simply has no address.
  """
  @spec client_address(map) :: String.t() | nil
  def client_address(context) when is_map(context) do
    context
    |> Map.get(:source_context, %{})
    |> Kernel.||(%{})
    |> Map.get(:ash_authentication_request, %{})
    |> Map.merge(Map.get(context, :ash_authentication_request, %{}) || %{})
    |> Map.get(:remote_ip)
    |> case do
      ip when is_binary(ip) -> ip
      _ -> nil
    end
  end

  def client_address(_context), do: nil

  defp challenge_purpose(strategy), do: to_string(strategy.name)

  defp base_query(token_resource, strategy) do
    name = to_string(strategy.name)

    token_resource
    |> Query.new()
    |> Query.set_context(%{private: %{ash_authentication?: true}})
    |> Query.filter(expr(purpose == ^@purpose))
    |> Query.filter(expr(extra_data["strategy"] == ^name))
  end

  defp live_challenges_query(strategy, token_resource, identity, context_opts) do
    identity = to_string(identity)
    tenant = tenant_string(strategy, Keyword.get(context_opts, :tenant))

    token_resource
    |> base_query(strategy)
    |> Query.filter(expr(extra_data["identity"] == ^identity))
    |> Query.filter(expr(extra_data["tenant"] == ^tenant))
    |> Query.filter(expr(expires_at > now()))
  end

  defp get_row(token_resource, id, context_opts) do
    TokenResource.Actions.get_token(
      token_resource,
      %{"jti" => id, "purpose" => @purpose},
      context_opts
    )
  end

  defp store(strategy, token, extra_data, context_opts) do
    token_resource = Info.authentication_tokens_token_resource!(strategy.resource)

    context_patch = %{private: %{ash_authentication?: true}}

    opts = Keyword.update(context_opts, :context, context_patch, &Map.merge(&1, context_patch))

    TokenResource.Actions.store_token(
      token_resource,
      %{"token" => token, "purpose" => @purpose, "extra_data" => extra_data},
      opts
    )
  end

  defp revoke(_token_resource, nil, _subject, _context_opts), do: :ok

  defp revoke(token_resource, jti, subject, context_opts) do
    unless TokenResource.Actions.jti_revoked?(token_resource, jti, context_opts) do
      TokenResource.Actions.revoke_jti(token_resource, jti, subject, context_opts)
    end

    :ok
  end

  defp read_opts(context_opts, token_resource) do
    {:ok, domain} = TokenResource.Info.token_domain(token_resource)

    context_opts
    |> Keyword.take([:actor, :tracer])
    |> Keyword.merge(domain: domain, authorize?: false)
  end

  defp created_at_field(token_resource) do
    {:ok, field} = TokenResource.Info.token_created_at_attribute_name(token_resource)
    field
  end

  defp expires_at(strategy) do
    {value, unit} = strategy.otp_lifetime
    DateTime.add(DateTime.utc_now(), seconds(value, unit), :second)
  end

  defp seconds(value, :days), do: value * 24 * 60 * 60
  defp seconds(value, :hours), do: value * 60 * 60
  defp seconds(value, :minutes), do: value * 60
  defp seconds(value, :seconds), do: value

  # An empty string rather than `nil` keeps the JSON comparison a plain equality
  # in every data layer, instead of needing a null-aware branch.
  defp tenant_string(strategy, nil),
    do: if(Otp.tenant_scoped_identity?(strategy), do: "", else: "")

  defp tenant_string(strategy, tenant) do
    if Otp.tenant_scoped_identity?(strategy) do
      to_string(Ash.ToTenant.to_tenant(tenant, strategy.resource))
    else
      ""
    end
  end

  defp generate_id, do: 16 |> :crypto.strong_rand_bytes() |> Base.url_encode64(padding: false)

  defp stringify(map) when is_map(map) do
    Map.new(map, fn {key, value} -> {to_string(key), stringify_value(value)} end)
  end

  defp stringify(other), do: other

  defp stringify_value(%DateTime{} = value), do: DateTime.to_iso8601(value)
  defp stringify_value(%Date{} = value), do: Date.to_iso8601(value)
  defp stringify_value(%Ash.CiString{} = value), do: to_string(value)
  defp stringify_value(value) when is_map(value) and not is_struct(value), do: stringify(value)
  defp stringify_value(value), do: value
end
