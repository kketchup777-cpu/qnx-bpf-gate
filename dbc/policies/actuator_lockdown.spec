# Reject-everything reference policy — the fail-safe posture.
# SPDX-License-Identifier: Apache-2.0
#
# This is the policy an operator loads when they want to prove the gateway can
# hold the actuator bus shut without touching the process, and it is also the
# posture the built-in failsafe program mirrors for the "no policy loaded" case.
#
# `default block` means: any frame that reaches the trailing verdict block is
# blocked. A single rule widens it by exactly one id, so the diff between this
# and dbc/policies/steer_guard.spec is a readable, reviewable safety delta.

name actuator_lockdown
budget 512
default block

# Allow read-only telemetry to continue flowing to the infotainment consumer —
# blocking status broadcasts would blind the HMI without improving safety.
rule telemetry_pass id=0x1A0 field=dlc op=le value=8 action=pass
