<!--
SPDX-FileCopyrightText: 2022 Alembic Pty Ltd

SPDX-License-Identifier: MIT
-->

# Password Authentication

## With a mix task

You can use `mix ash_authentication.add_strategy password` to install this strategy.
The rest of the guide is in the case that you wish to proceed manually.

## Add Bcrypt To your dependencies

This step is not strictly necessary, but in the next major version of `AshAuthentication`,
`Bcrypt` will be an optional dependency. This will make that upgrade slightly easier.

```elixir
{:bcrypt_elixir, "~> 3.0"}
```

## Add Attributes

Add an `email` (or `username`) and `hashed_password` attribute to your user resource.

```elixir
# lib/my_app/accounts/user.ex
attributes do
  ...
  attribute :email, :ci_string, allow_nil?: false, public?: true
  attribute :hashed_password, :string, allow_nil?: false, sensitive?: true
end
```

Ensure that the `email` (or username) is unique.

```elixir
# lib/my_app/accounts/user.ex
identities do
  identity :unique_email, [:email]
  # or
  identity :unique_username, [:username]
end
```

## Add the password strategy

Configure it to use the `:email` or `:username` as the identity field.

```elixir
# lib/my_app/accounts/user.ex
authentication do
  ...
  strategies do
    password :password do
      identity_field :email
      # or
      identity_field :username
    end
  end
end
```

Now we have enough in place to register and sign-in users using the
`AshAuthentication.Strategy` protocol.

## Password resets

`resettable` adds a reset flow. By default it mints a JWT and hands it to your
sender to put in a link:

```elixir
password :password do
  identity_field :email

  resettable do
    sender MyApp.Accounts.User.Senders.SendPasswordResetEmail
  end
end
```

### Resetting with a delivered code

On a phone-first product the reset is six digits typed into a box — the same
reason `magic_link` is not an OTP. `mode :code` sends a code instead of a link:

```elixir
password :password do
  identity_field :phone

  resettable do
    sender MyApp.Sms

    mode :code                  # :token (the default, a JWT link) | :code
    code_length 6
    code_lifetime {10, :minutes}

    sign_in_after_reset? false  # a reset has always been implicitly a sign-in
  end
end
```

```elixir
{:ok, challenge} = MyApp.Accounts.request_password_reset(%{phone: "+201000000000"})

{:ok, _user} =
  MyApp.Accounts.reset_password(%{
    challenge_id: challenge.id,
    code: "480912",
    password: "new-one",
    password_confirmation: "new-one"
  })
```

The code is issued through the same challenge store the OTP strategy uses — see
[One-time passwords](otp.md) — on a channel named after the reset action. That
namespacing is what stops a reset code being presented to a sign-in, or a
sign-in code resetting a password.

Three behaviours are worth knowing:

- **The user is found from the challenge, never from the request.** A caller able
  to name an identity alongside a code it holds could otherwise reset somebody
  else's password.
- **Every session open before the reset is revoked**, because a reset by code is
  what somebody does when they have lost access. Where the resource has the
  `log_out_everywhere` add-on this is delegated to it, so its
  `on_revoke` hook closes live connections as well.
- **The code is spent on success, not on verification.** The likeliest failure on
  a reset screen is "must be different from your current password", and being
  sent back to your messages for a fresh code because you chose a bad one is not
  the behaviour anybody wants. See `consume_on` in
  [One-time passwords](otp.md).

An unknown identity is answered with a challenge too, in exactly the shape a
known one gets, so the response cannot be used to tell which identities are
registered. No code is sent for it, so nothing can ever complete it.

`issuance_limits` takes the same shape here as on the OTP strategy, and is
counted from the same store:

```elixir
resettable do
  mode :code
  sender MyApp.Sms
  issuance_limits [identity: {5, {1, :hour}}, client_address: {20, {1, :hour}}]
end
```
