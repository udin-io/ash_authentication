# SPDX-FileCopyrightText: 2022 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule AshAuthentication.Strategy.Otp.Transformer do
  @moduledoc """
  DSL transformer for OTP strategy.
  """

  alias Ash.Resource
  alias AshAuthentication.Strategy.Otp
  alias Spark.Dsl.Transformer
  import AshAuthentication.Utils
  import AshAuthentication.Validations
  import AshAuthentication.Strategy.Custom.Helpers

  @doc false
  @spec transform(Otp.t(), dsl_state) :: {:ok, Otp.t() | dsl_state} | {:error, any}
        when dsl_state: map
  def transform(strategy, dsl_state) do
    with :ok <-
           validate_token_generation_enabled(
             dsl_state,
             "Token generation must be enabled for the OTP strategy to work."
           ),
         strategy <- maybe_set_sign_in_action_name(strategy),
         strategy <- maybe_set_request_action_name(strategy),
         strategy <- maybe_set_lookup_action_name(strategy),
         strategy <- maybe_set_verify_action_name(strategy),
         strategy <- resolve_resend(strategy),
         strategy <- maybe_set_complete_action_name(strategy),
         strategy <- maybe_set_otp_generator(strategy),
         strategy <- maybe_transform_otp_lifetime(strategy),
         strategy <- transform_audit_log_window(strategy),
         {:ok, dsl_state} <-
           maybe_build_action(
             dsl_state,
             strategy.lookup_action_name,
             &build_lookup_action(&1, strategy)
           ),
         {:ok, dsl_state} <- maybe_build_sign_in_action(dsl_state, strategy),
         {:ok, dsl_state} <-
           maybe_build_action(
             dsl_state,
             strategy.request_action_name,
             &build_request_action(&1, strategy)
           ),
         {:ok, dsl_state} <- maybe_build_verify_action(dsl_state, strategy),
         {:ok, dsl_state} <- maybe_build_resend_action(dsl_state, strategy),
         {:ok, dsl_state} <- maybe_build_complete_action(dsl_state, strategy) do
      dsl_state =
        dsl_state
        |> then(
          &register_strategy_actions(
            strategy_action_names(strategy),
            &1,
            strategy
          )
        )
        |> put_strategy(strategy)

      {:ok, dsl_state}
    end
  end

  defp strategy_action_names(strategy) do
    [strategy.request_action_name, strategy.lookup_action_name]
    |> maybe_append(
      AshAuthentication.Strategy.Enabled.statically_enabled?(strategy.sign_in_enabled?),
      strategy.sign_in_action_name
    )
    |> maybe_append(strategy.verify_enabled?, strategy.verify_action_name)
    |> maybe_append(strategy.resend_enabled?, strategy.resend_action_name)
    |> maybe_append(strategy.defer_registration_attributes?, strategy.complete_action_name)
  end

  # Setting `resend_action_name` is itself a request for the action, so that the
  # option a reader reaches for first is enough on its own.
  defp resolve_resend(strategy) when not is_nil(strategy.resend_action_name),
    do: %{strategy | resend_enabled?: true}

  defp resolve_resend(strategy) when strategy.resend_enabled? == true,
    do: %{strategy | resend_action_name: :"resend_#{strategy.name}"}

  defp resolve_resend(strategy), do: strategy

  # sobelow_skip ["DOS.StringToAtom"]
  defp maybe_set_complete_action_name(strategy) when is_nil(strategy.complete_action_name),
    do: %{strategy | complete_action_name: String.to_atom("complete_#{strategy.name}")}

  defp maybe_set_complete_action_name(strategy), do: strategy

  defp maybe_build_resend_action(dsl_state, strategy) when strategy.resend_enabled? != true,
    do: {:ok, dsl_state}

  defp maybe_build_resend_action(dsl_state, strategy) do
    maybe_build_action(
      dsl_state,
      strategy.resend_action_name,
      &build_resend_action(&1, strategy)
    )
  end

  defp build_resend_action(dsl_state, strategy) do
    Transformer.build_entity(Resource.Dsl, [:actions], :action,
      name: strategy.resend_action_name,
      arguments: [
        Transformer.build_entity!(Resource.Dsl, [:actions, :action], :argument,
          name: :challenge_id,
          type: :string,
          allow_nil?: false,
          sensitive?: true,
          description: "The challenge to issue a fresh code for."
        )
      ],
      returns: Ash.Type.Struct,
      constraints: [instance_of: Otp.Challenge],
      run: Otp.ResendAction,
      preparations: request_brute_force_preparations(strategy, strategy.resend_action_name),
      touches_resources: brute_force_touches_resources(dsl_state, strategy),
      description: "Send a fresh one-time password for an existing challenge."
    )
  end

  defp maybe_build_complete_action(dsl_state, strategy)
       when strategy.defer_registration_attributes? != true,
       do: {:ok, dsl_state}

  defp maybe_build_complete_action(dsl_state, strategy) do
    maybe_build_action(
      dsl_state,
      strategy.complete_action_name,
      &build_complete_action(&1, strategy)
    )
  end

  defp build_complete_action(dsl_state, strategy) do
    arguments = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :create], :argument,
        name: :challenge_id,
        type: :string,
        allow_nil?: false,
        sensitive?: true,
        description: "The challenge the code was issued for."
      ),
      Transformer.build_entity!(Resource.Dsl, [:actions, :create], :argument,
        name: strategy.otp_param_name,
        type: :string,
        allow_nil?: false,
        sensitive?: true,
        description: "The one-time password which was delivered."
      )
    ]

    changes = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :create], :change,
        change: Otp.CompleteRegistrationChange
      )
    ]

    metadata = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :create], :metadata,
        name: :token,
        type: :string,
        allow_nil?: false
      )
    ]

    identity =
      Enum.find(Ash.Resource.Info.identities(dsl_state), &(&1.keys == [strategy.identity_field]))

    Transformer.build_entity(Resource.Dsl, [:actions], :create,
      name: strategy.complete_action_name,
      arguments: arguments,
      changes: changes,
      metadata: metadata,
      upsert?: true,
      upsert_identity: identity.name,
      upsert_fields: [strategy.identity_field],
      description: "Create the record a two-step registration collected in step one."
    )
  end

  defp maybe_build_sign_in_action(dsl_state, strategy) do
    if AshAuthentication.Strategy.Enabled.statically_enabled?(strategy.sign_in_enabled?) do
      maybe_build_action(
        dsl_state,
        strategy.sign_in_action_name,
        &build_sign_in_action(&1, strategy)
      )
    else
      {:ok, dsl_state}
    end
  end

  defp maybe_build_verify_action(dsl_state, strategy) when strategy.verify_enabled? != true,
    do: {:ok, dsl_state}

  defp maybe_build_verify_action(dsl_state, strategy) do
    maybe_build_action(
      dsl_state,
      strategy.verify_action_name,
      &build_verify_action(&1, strategy)
    )
  end

  defp build_verify_action(dsl_state, strategy) do
    identity_attribute = Resource.Info.attribute(dsl_state, strategy.identity_field)

    arguments = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :action], :argument,
        name: strategy.identity_field,
        type: identity_attribute.type,
        allow_nil?: false,
        description: "The identity the one-time password was sent to."
      ),
      Transformer.build_entity!(Resource.Dsl, [:actions, :action], :argument,
        name: strategy.otp_param_name,
        type: :string,
        allow_nil?: false,
        sensitive?: true,
        description: "The one-time password to check."
      )
    ]

    Transformer.build_entity(Resource.Dsl, [:actions], :action,
      name: strategy.verify_action_name,
      arguments: arguments,
      returns: Ash.Type.Boolean,
      run: Otp.VerifyAction,
      preparations: request_brute_force_preparations(strategy, strategy.verify_action_name),
      touches_resources: brute_force_touches_resources(dsl_state, strategy),
      description: "Is the provided one-time password valid for this identity?"
    )
  end

  defp maybe_transform_otp_lifetime(strategy) when is_integer(strategy.otp_lifetime),
    do: %{strategy | otp_lifetime: {strategy.otp_lifetime, :minutes}}

  defp maybe_transform_otp_lifetime(strategy), do: strategy

  defp transform_audit_log_window(strategy) when is_integer(strategy.audit_log_window),
    do: %{strategy | audit_log_window: strategy.audit_log_window * 60}

  defp transform_audit_log_window(strategy) when is_tuple(strategy.audit_log_window) do
    {value, unit} = strategy.audit_log_window

    seconds =
      case unit do
        :days -> value * 24 * 60 * 60
        :hours -> value * 60 * 60
        :minutes -> value * 60
        :seconds -> value
      end

    %{strategy | audit_log_window: seconds}
  end

  # sobelow_skip ["DOS.StringToAtom"]
  defp maybe_set_sign_in_action_name(strategy) when is_nil(strategy.sign_in_action_name),
    do: %{strategy | sign_in_action_name: String.to_atom("sign_in_with_#{strategy.name}")}

  defp maybe_set_sign_in_action_name(strategy), do: strategy

  # sobelow_skip ["DOS.StringToAtom"]
  defp maybe_set_request_action_name(strategy) when is_nil(strategy.request_action_name),
    do: %{strategy | request_action_name: String.to_atom("request_#{strategy.name}")}

  defp maybe_set_request_action_name(strategy), do: strategy

  # sobelow_skip ["DOS.StringToAtom"]
  defp maybe_set_lookup_action_name(strategy) when is_nil(strategy.lookup_action_name),
    do: %{strategy | lookup_action_name: String.to_atom("get_by_#{strategy.identity_field}")}

  defp maybe_set_lookup_action_name(strategy), do: strategy

  # sobelow_skip ["DOS.StringToAtom"]
  defp maybe_set_verify_action_name(strategy) when is_nil(strategy.verify_action_name),
    do: %{strategy | verify_action_name: String.to_atom("verify_with_#{strategy.name}")}

  defp maybe_set_verify_action_name(strategy), do: strategy

  defp maybe_set_otp_generator(strategy) when is_nil(strategy.otp_generator),
    do: %{strategy | otp_generator: Otp.DefaultGenerator}

  defp maybe_set_otp_generator(strategy), do: strategy

  # Only when `sign_in_enabled?` is a runtime predicate — a boolean is answered
  # when the action is built. The guard goes first so a refused request never
  # reaches the code check.
  defp sign_in_enabled_preparations(strategy) do
    if AshAuthentication.Strategy.Enabled.runtime?(strategy.sign_in_enabled?) do
      [
        Transformer.build_entity!(Resource.Dsl, [:actions, :read], :prepare,
          preparation: AshAuthentication.Strategy.SignInEnabledPreparation
        )
      ]
    else
      []
    end
  end

  defp sign_in_enabled_changes(strategy) do
    if AshAuthentication.Strategy.Enabled.runtime?(strategy.sign_in_enabled?) do
      [
        Transformer.build_entity!(Resource.Dsl, [:actions, :create], :change,
          change: AshAuthentication.Strategy.SignInEnabledChange
        )
      ]
    else
      []
    end
  end

  defp build_sign_in_action(dsl_state, strategy) do
    if strategy.registration_enabled? do
      build_sign_in_create_action(dsl_state, strategy)
    else
      build_sign_in_read_action(dsl_state, strategy)
    end
  end

  defp build_sign_in_create_action(dsl_state, strategy) do
    identity_attribute = Resource.Info.attribute(dsl_state, strategy.identity_field)

    arguments = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :create], :argument,
        name: strategy.identity_field,
        type: identity_attribute.type,
        allow_nil?: false
      ),
      Transformer.build_entity!(Resource.Dsl, [:actions, :create], :argument,
        name: strategy.otp_param_name,
        type: :string,
        allow_nil?: false
      )
    ]

    changes =
      sign_in_enabled_changes(strategy) ++
        [
          Transformer.build_entity!(Resource.Dsl, [:actions, :create], :change,
            change: Otp.SignInChange
          )
        ]

    metadata = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :create], :metadata,
        name: :token,
        type: :string,
        allow_nil?: false
      )
    ]

    identity =
      Enum.find(Ash.Resource.Info.identities(dsl_state), fn identity ->
        identity.keys == [strategy.identity_field]
      end)

    # `upsert_fields` is deliberately left as the identity alone. It governs what
    # happens *on conflict* — that is, when an existing user signs in — and the
    # registration fields belong to registration: rewriting a user's profile from
    # whatever a sign-in form happened to submit is not what anyone asked for.
    Transformer.build_entity(Resource.Dsl, [:actions], :create,
      name: strategy.sign_in_action_name,
      accept: Enum.uniq(List.wrap(strategy.register_action_accept)),
      arguments: arguments,
      changes: changes,
      metadata: metadata,
      upsert?: true,
      upsert_identity: identity.name,
      upsert_fields: [strategy.identity_field]
    )
  end

  defp build_sign_in_read_action(dsl_state, strategy) do
    identity_attribute = Resource.Info.attribute(dsl_state, strategy.identity_field)

    arguments = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :argument,
        name: strategy.identity_field,
        type: identity_attribute.type,
        allow_nil?: false
      ),
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :argument,
        name: strategy.otp_param_name,
        type: :string,
        allow_nil?: false
      )
    ]

    preparations =
      sign_in_enabled_preparations(strategy) ++
        sign_in_brute_force_preparations(strategy, strategy.sign_in_action_name) ++
        [
          Transformer.build_entity!(Resource.Dsl, [:actions, :read], :prepare,
            preparation: Otp.SignInPreparation
          )
        ]

    metadata = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :metadata,
        name: :token,
        type: :string,
        allow_nil?: false
      )
    ]

    Transformer.build_entity(Resource.Dsl, [:actions], :read,
      name: strategy.sign_in_action_name,
      arguments: arguments,
      preparations: preparations,
      metadata: metadata,
      get?: true
    )
  end

  defp build_lookup_action(dsl_state, strategy) do
    identity_attribute = Resource.Info.attribute(dsl_state, strategy.identity_field)
    field = strategy.identity_field

    arguments = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :read], :argument,
        name: field,
        type: identity_attribute.type,
        allow_nil?: false,
        description: "The #{field} to look up."
      )
    ]

    Transformer.build_entity(Resource.Dsl, [:actions], :read,
      name: strategy.lookup_action_name,
      arguments: arguments,
      get_by: [field],
      get?: true,
      description: "Look up a user by #{field}."
    )
  end

  defp build_request_action(dsl_state, strategy) do
    identity_attribute = Resource.Info.attribute(dsl_state, strategy.identity_field)

    arguments = [
      Transformer.build_entity!(Resource.Dsl, [:actions, :action], :argument,
        name: strategy.identity_field,
        type: identity_attribute.type,
        allow_nil?: false,
        description: "The identity to send a one-time password to."
      )
    ]

    arguments = arguments ++ deferred_registration_arguments(dsl_state, strategy)

    preparations = request_brute_force_preparations(strategy, strategy.request_action_name)
    touches_resources = brute_force_touches_resources(dsl_state, strategy)

    returns =
      if Otp.ChallengeStore.active?(strategy) do
        [returns: Ash.Type.Struct, constraints: [instance_of: Otp.Challenge]]
      else
        []
      end

    Transformer.build_entity(
      Resource.Dsl,
      [:actions],
      :action,
      [
        name: strategy.request_action_name,
        arguments: arguments,
        run: Otp.Request,
        preparations: preparations,
        touches_resources: touches_resources,
        description: "Send a one-time password to a user if they exist."
      ] ++ returns
    )
  end

  # With `defer_registration_attributes?` the registration fields arrive at the
  # request step rather than with the code, and are held with the challenge.
  defp deferred_registration_arguments(_dsl_state, %{defer_registration_attributes?: false}),
    do: []

  defp deferred_registration_arguments(dsl_state, strategy) do
    Enum.map(strategy.register_action_accept, fn field ->
      attribute = Resource.Info.attribute(dsl_state, field)

      Transformer.build_entity!(Resource.Dsl, [:actions, :action], :argument,
        name: field,
        type: attribute.type,
        constraints: attribute.constraints,
        allow_nil?: true,
        description: "Held with the challenge until the code comes back."
      )
    end)
  end

  defp sign_in_brute_force_preparations(strategy, action_name) do
    case strategy.brute_force_strategy do
      {:preparation, preparation} ->
        [
          Transformer.build_entity!(Resource.Dsl, [:actions, :read], :prepare,
            preparation: preparation
          )
        ]

      {:audit_log, _audit_log_name} ->
        [
          Transformer.build_entity!(Resource.Dsl, [:actions, :read], :prepare,
            preparation:
              {AshAuthentication.AddOn.AuditLog.BruteForcePreparation, action_name: action_name}
          )
        ]

      _ ->
        []
    end
  end

  defp request_brute_force_preparations(strategy, action_name) do
    case strategy.brute_force_strategy do
      {:preparation, preparation} ->
        [
          Transformer.build_entity!(Resource.Dsl, [:actions, :action], :prepare,
            preparation: preparation
          )
        ]

      {:audit_log, _audit_log_name} ->
        [
          Transformer.build_entity!(Resource.Dsl, [:actions, :action], :prepare,
            preparation:
              {AshAuthentication.AddOn.AuditLog.IdentityBruteForcePreparation,
               action_name: action_name}
          )
        ]

      _ ->
        []
    end
  end

  defp brute_force_touches_resources(dsl_state, strategy) do
    module = Transformer.get_persisted(dsl_state, :module)

    with {:audit_log, audit_log} <- strategy.brute_force_strategy,
         {:ok, audit_log} <- AshAuthentication.Info.strategy(dsl_state, audit_log) do
      Enum.uniq([module, audit_log.audit_log_resource])
    else
      _ -> [module]
    end
  end
end
