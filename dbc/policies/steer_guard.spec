# Reference safety policy spec — Sealed-SDV zonal CAN gateway
# SPDX-License-Identifier: Apache-2.0
#
# Compile with:
#   sealed-gate-cli compile --spec dbc/policies/steer_guard.spec \
#       --key keys/dev.priv --out out/steer_guard.sealed
#
# Grammar: docs/CONTRACTS.md §8. Limits: c_gateway/include/sg_abi.h.
#
# Threat model this policy encodes (docs/ARCHITECTURE.md):
#   1. Steering torque injection: an infotainment process writes 0x120 with a
#      torque demand above the road-wheel limit. Blocked by rule 1.
#   2. Truncated steering frames: a malformed 0x120 with dlc < 8 reaching the
#      actuator. Blocked by rule 2.
#   3. Unknown-id spray: any id the zonal gateway has no matrix entry for is
#      never forwarded to the actuator bus. Blocked by rule 3.
#   4. Throttle over-request beyond the pedal's mechanical range. Rule 4.
#   5. Everything else (telemetry, in-range steering/throttle) passes.

name steer_guard
budget 2048
default pass

# Rule 1 — the headline safety check: reject out-of-range steering torque.
# SteerTorque is u16 at data[0..2]; raw > 2000 counts means the demand did not
# come from a road wheel.
rule steer_torque_limit id=0x120 field=u16@0 op=gt value=2000 action=block

# Rule 2 (C7) — SOURCE IDENTITY. A steering command may only come from the
# chassis unit. `field=ingress` is not a frame field: the gateway derives it from
# the /dev/can-gate/in/<name> node the writer opened, so a compromised
# infotainment process cannot reach the actuator bus by writing the same bytes it
# would have been allowed to write if it were the chassis. This is the whole
# point of splitting one node into three.
#
# Note the direction: op=ne value=1 blocks anything that is NOT chassis, which
# includes ingress 0 (unbound), so an unproven sender fails closed.
rule steer_from_chassis id=0x120 field=ingress op=ne value=1 action=block

# Rule 3 — a steering frame that is not exactly 8 bytes is malformed.
rule steer_dlc_full     id=0x120 field=dlc    op=ne value=8    action=block

# Rule 4 — no matrix entry => never forward to the actuator bus.
# For `id=*` the tested value is can_id_class(): UNKNOWN is 0. So the rule
# fires when class EQUALS 0. Writing `op=ne value=0` here would invert the
# safety property and block every known id -- which is exactly how an earlier
# draft of this file managed to block all legitimate steering frames while
# still "passing" a naive test suite.
rule unknown_id         id=*     field=none   op=eq value=0    action=block

# Rule 5 — pedals cannot ask for more than 100% (raw 250 at factor 0.4).
rule throttle_range     id=0x130 field=u8@0   op=gt value=250  action=block
