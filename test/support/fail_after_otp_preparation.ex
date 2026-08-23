# SPDX-FileCopyrightText: 2026 Alembic Pty Ltd
#
# SPDX-License-Identifier: MIT

defmodule Example.FailAfterOtpPreparation do
  @moduledoc """
  Fails a read *after* the OTP preparation has already checked the code.

  Stands in for the ordinary reasons a step fails once the code itself is
  correct — a password that is too similar to the old one, an unticked terms
  box — so that `consume_on` can be observed.
  """
  use Ash.Resource.Preparation

  @doc false
  @impl true
  def prepare(query, _opts, _context) do
    if Ash.Query.get_argument(query, :fail_after_verification) do
      Ash.Query.after_action(query, fn _query, _records ->
        {:error, Ash.Error.Invalid.exception(errors: [%Ash.Error.Query.NotFound{}])}
      end)
    else
      query
    end
  end
end
