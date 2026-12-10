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
