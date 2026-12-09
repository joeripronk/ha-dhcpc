# OSPF Graceful Restart (RFC 3623) - implementation tracker

Goal: a planned ha-dhcpc restart (deploy/upgrade) must not drop OSPF routes.
Restarting router signals helpers via a Grace-LSA; helpers keep its LSAs and
routes for the grace period instead of flushing them at the 3s dead timer.

## Rounds (each: implement -> netns test -> review -> commit)

- [x] R0 Study OSPF stack (neighbor FSM, LSA originate/flood, persistence, netns harness)
- [x] R1 Grace-LSA: constants, body build/parse, originate on planned restart
- [x] R2 Helper mode: per-neighbor grace state, suppress dead-timer LSA flush, exit conditions
- [x] R3 Restarting side: keep forwarding (route hold) + integrate with cluster graceful window
- [x] R4 Netns test: restart one node, assert routes survive; review + docs

## Commits
- 2e608e5 round1: Grace-LSA origination + helper mode (+test; review fix per-neighbor MaxAge filter)
- 6dcf3bd round3: restarting-side retention verified (+test; no source change)
- 6e8631d round4: full restart test + RFC 3623 docs (+VLAN doc additions that were staged)

## Scope limits
- no restarting-router LSDB consistency re-checking, sham-links, secondary-address
- helper state in-memory; planned restarts only; restart checks/flooding retransmit assumed working

## Notes
- Grace-LSA (RFC 3623): Opaque LS type 9 (link-local), LSID 0, adv = restarting router-id.
  Body: Opaque type 3, Opaque ID 0, TLV1 grace period (4B), TLV2 reason (1B).
- Current graceful-restart only freezes the LSDB (cluster-level); it does not
  keep the adjacency or forwarding, and dead_interval_s=3 defeats it.
