module LocalAuth.State

(* Arithmetic policy for candidate state updates. Clocks and stored values are
   inputs. Credential signatures, MACs and persistence belong to the caller. *)
let u32_max : nat = 4294967295

type counter_result =
  | CounterOkZero
  | CounterOkAdvanced of (next:nat{next < u32_max})
  | CounterDidNotAdvance
  | CounterExhausted

let evaluate_counter (stored: nat{stored <= u32_max}) (observed: nat{observed <= u32_max})
  : Tot counter_result =
  if stored = u32_max || observed = u32_max then CounterExhausted
  else if stored = 0 && observed = 0 then CounterOkZero
  else if observed > stored then CounterOkAdvanced observed
  else CounterDidNotAdvance

let lemma_counter_never_wraps_or_confuses_exhaustion
  (stored: nat{stored <= u32_max})
  (observed: nat{observed <= u32_max})
  : Lemma
    (ensures (
      ((stored = u32_max \/ observed = u32_max) <==> (evaluate_counter stored observed = CounterExhausted)) /\
      (CounterOkAdvanced? (evaluate_counter stored observed) ==> observed > stored /\ observed < u32_max)))
  = ()

let totp_step_eligible (now:nat) (prior:option nat) (step:nat) : Tot bool =
  let current = now / 30 in
  let newer = match prior with | None -> true | Some last -> step > last in
  step <= current + 1 && current <= step + 1 && newer

let accepted_step_cannot_recur (now:nat) (next_now:nat) (prior:option nat) (step:nat)
  : Lemma
    (requires (totp_step_eligible now prior step))
    (ensures (not (totp_step_eligible next_now (Some step) step)))
  = ()

let current_step_is_reachable (now:nat)
  : Lemma (ensures (totp_step_eligible now None (now / 30)))
  = ()

(* Challenge reservation, before parsing a response. The clock and the stored
   timestamps are signed seconds. The adapter establishes the transaction.
   A usable claim is permission to check a response only. *)
let challenge_live (issued expires now:int) : Tot bool =
  0 <= issued && 120 <= expires - issued && expires - issued <= 300 &&
  issued <= now && now < expires

type claim_result = {
  consumed: bool;
  may_check: bool
}

let claim (used bound:bool) (issued expires now:int) : Tot claim_result =
  if not bound then { consumed = used; may_check = false }
  else if used then { consumed = true; may_check = false }
  else { consumed = true; may_check = challenge_live issued expires now }

let bound_claim_is_final (used:bool) (issued expires now retry:int)
  : Lemma
    (ensures (
      let first = claim used true issued expires now in
      first.consumed /\
      (first.may_check ==> (not used /\ issued <= now /\ now < expires /\
                            120 <= expires - issued /\ expires - issued <= 300)) /\
      not (claim first.consumed true issued expires retry).may_check))
  = ()

let foreign_transaction_preserves_state (used:bool) (issued expires now:int)
  : Lemma
    (ensures (
      let result = claim used false issued expires now in
      result.consumed = used /\ not result.may_check))
  = ()

let fresh_challenge_is_usable (issued:nat) (ttl:nat{120 <= ttl /\ ttl <= 300})
  : Lemma (ensures ((claim false true issued (issued + ttl) issued).may_check))
  = ()
