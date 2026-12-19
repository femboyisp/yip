module
prelude
import Init.Data.BitVec.Lemmas
import Init.Data.Nat.Lemmas
import Init.Data.Int.Lemmas
import Init.Omega
import Spec
public import Expected
import Anneal.MirWp
import Anneal.MirWp.Scalars
import Anneal.MirWp.Reflection
import Anneal.MirWp.V2ReturnMem
import Anneal.MirWp.V2StepShield

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp

private theorem ofNat128_toNat_u16 (x : BitVec 16) :
    (BitVec.ofNat 128 x.toNat).toNat = x.toNat := by
  have hx : x.toNat < Nat.pow 2 128 := Nat.lt_trans x.isLt (by decide)
  exact Nat.mod_eq_of_lt hx

private theorem u16_lt_mod (x : BitVec 16) :
    (BitVec.ofNat 128 x.toNat).toNat < intWidthModulus .i16 := by
  rw [ofNat128_toNat_u16]
  exact x.isLt

private theorem u16_trunc (x : BitVec 16) :
    truncateBits .i16 (BitVec.ofNat 128 x.toNat) = BitVec.ofNat 128 x.toNat :=
  truncateBits_of_toNat_lt (u16_lt_mod x)

private theorem u16_checkValV2 (x : BitVec 16) :
    checkValV2 (Spec.u16Val x) (.int .i16 false) = true := by
  unfold checkValV2
  exact checkVal_int_iff.mpr ⟨BitVec.ofNat 128 x.toNat, rfl, u16_trunc x⟩

private theorem scalar_u16_of_checkValV2 (v : Val)
    (h : checkValV2 v (.int .i16 false) = true) :
    ∃ x : BitVec 16, v = Spec.u16Val x := by
  cases v with
  | scalar sv =>
    change checkVal (.scalar sv) (.int .i16 false) = true at h
    obtain ⟨bits, hEq, htrunc⟩ := checkVal_int_iff.mp h
    have hToNat : bits.toNat = Nat.mod bits.toNat (intWidthModulus .i16) := by
      rw [← toNat_truncateBits .i16 bits, htrunc]
    have hlt : bits.toNat < 65536 := by
      rw [hToNat]
      exact Nat.mod_lt _ (by decide)
    refine ⟨BitVec.ofNat 16 bits.toNat, ?_⟩
    rw [hEq]
    unfold Spec.u16Val
    congr 1; congr 1
    apply bitVec_eq_of_toNat_eq
    have h16 : (BitVec.ofNat 16 bits.toNat).toNat = bits.toNat := Nat.mod_eq_of_lt hlt
    rw [h16]
    exact (Nat.mod_eq_of_lt (Nat.lt_trans hlt (show 65536 < Nat.pow 2 128 by decide))).symm
  | _ => simp [checkValV2] at h

private theorem bool_of_checkValV2 (v : Val)
    (h : checkValV2 v .bool = true) :
    ∃ b : Bool, v = .bool b := by
  cases v with
  | bool b => exact ⟨b, rfl⟩
  | _ => simp [checkValV2] at h

private theorem satSub_u16_ok (m : MemoryState) (a : BitVec 16) (c : Nat) (hc : c < 65536) :
    execCoreCallOpWithMemOutcome m (.numSaturatingSub .i16 false)
      [(.int .i16 false, Spec.u16Val a),
       (.int .i16 false, .scalar ⟨.i16, false, BitVec.ofNat 128 c⟩)]
      (.int .i16 false) =
      .ok (Spec.u16Val (BitVec.ofNat 16 (a.toNat - c))) m := by
  have ha : (BitVec.ofNat 128 a.toNat).toNat = a.toNat := ofNat128_toNat_u16 a
  have hc128 : (BitVec.ofNat 128 c).toNat = c :=
    Nat.mod_eq_of_lt (Nat.lt_trans hc (show 65536 < Nat.pow 2 128 by decide))
  have hsub_lt : a.toNat - c < 65536 := Nat.lt_of_le_of_lt (Nat.sub_le _ _) a.isLt
  have hsub16 : (BitVec.ofNat 16 (a.toNat - c)).toNat = a.toNat - c :=
    Nat.mod_eq_of_lt hsub_lt
  have ha_trunc : truncateBits .i16 (BitVec.ofNat 128 a.toNat) = BitVec.ofNat 128 a.toNat := u16_trunc a
  have hc_trunc : truncateBits .i16 (BitVec.ofNat 128 c) = BitVec.ofNat 128 c := by
    apply truncateBits_of_toNat_lt
    rw [hc128]; exact hc
  change CoreCallOutcome.ofExcept
    (match saturateScalar .i16 false
        (Int.ofNat (truncateBits .i16 (BitVec.ofNat 128 a.toNat)).toNat -
         Int.ofNat (truncateBits .i16 (BitVec.ofNat 128 c)).toNat) with
      | .error k => .error k
      | .ok sv => .ok (.scalar sv, m)) = _
  rw [ha_trunc, hc_trunc, ha, hc128]
  unfold Spec.u16Val
  rw [hsub16]
  unfold saturateScalar truncateScalarWithHostOverflow
  cases hle : Nat.ble a.toNat c with
  | true =>
    have hLe : a.toNat ≤ c := Nat.le_of_ble_eq_true hle
    have hSub0 : a.toNat - c = 0 := Nat.sub_eq_zero_of_le hLe
    rw [hSub0]
    cases hEq : Nat.beq a.toNat c with
    | true =>
      rw [Nat.eq_of_beq_eq_true hEq, Int.sub_self]
      rfl
    | false =>
      have hNe : a.toNat ≠ c := fun h => by rw [h, Nat.beq_refl] at hEq; cases hEq
      have hLt : a.toNat < c := Nat.lt_of_le_of_ne hLe hNe
      have hNeg : (a.toNat : Int) - (c : Int) < 0 := by omega
      have hDec : decide (Int.ofNat a.toNat - Int.ofNat c < 0) = true := decide_eq_true hNeg
      have hHost : intHostOverflow false (Int.ofNat a.toNat - Int.ofNat c) = true := by
        unfold intHostOverflow; simp; exact Or.inl hNeg
      have hTruncOk : ∃ sv ovf, truncateScalar .i16 false (Int.ofNat a.toNat - Int.ofNat c) = .ok (sv, ovf) := by
        unfold truncateScalar; exact ⟨_, _, rfl⟩
      obtain ⟨sv, ovf, hTr⟩ := hTruncOk
      rw [hTr, hHost]
      simp [hNeg, CoreCallOutcome.ofExcept]
  | false =>
    have hGt : c < a.toNat := Nat.lt_of_not_ge (fun h => by rw [Nat.ble_eq_true_of_le h] at hle; cases hle)
    have hIntSub : Int.ofNat a.toNat - Int.ofNat c = Int.ofNat (a.toNat - c) := by
      change (a.toNat : Int) - (c : Int) = ((a.toNat - c : Nat) : Int); omega
    rw [hIntSub]
    have hNotLt0 : ¬ ((a.toNat - c : Nat) : Int) < 0 := by omega
    have hNotGt128 : ¬ (340282366920938463463374607431768211456 : Int) ≤ ((a.toNat - c : Nat) : Int) := by omega
    have hHost : intHostOverflow false (Int.ofNat (a.toNat - c)) = false := by
      unfold intHostOverflow
      simp [hNotLt0, hNotGt128]
    have htrunc : truncateBits .i16 (BitVec.ofNat 128 (a.toNat - c)) = BitVec.ofNat 128 (a.toNat - c) := by
      apply truncateBits_of_toNat_lt
      change (a.toNat - c) % Nat.pow 2 128 < intWidthModulus .i16
      rw [Nat.mod_eq_of_lt (Nat.lt_trans hsub_lt (show 65536 < Nat.pow 2 128 by decide))]
      exact hsub_lt
    have hbv : bvOfInt 128 (Int.ofNat (a.toNat - c)) = BitVec.ofNat 128 (a.toNat - c) := by
      unfold bvOfInt intEmod
      dsimp only
      change BitVec.ofNat 128 ((a.toNat - c) % Nat.pow 2 128) = BitVec.ofNat 128 (a.toNat - c)
      rw [Nat.mod_eq_of_lt (Nat.lt_trans hsub_lt (show 65536 < Nat.pow 2 128 by decide))]
    have hTruncScalar : truncateScalar .i16 false (Int.ofNat (a.toNat - c)) =
        .ok (⟨.i16, false, BitVec.ofNat 128 (a.toNat - c)⟩, false) := by
      unfold truncateScalar
      dsimp only
      rw [hbv, htrunc]
      simp
    rw [hTruncScalar, hHost]
    rfl

private theorem cmpMax_u16_ok (m : MemoryState) (a : BitVec 16) (c : Nat) (hc : c < 65536) :
    execCoreCallOpWithMemOutcome m (.cmpMax .i16 false)
      [(.int .i16 false, Spec.u16Val a),
       (.int .i16 false, .scalar ⟨.i16, false, BitVec.ofNat 128 c⟩)]
      (.int .i16 false) =
      .ok (Spec.u16Val (BitVec.ofNat 16 (if a.toNat ≤ c then c else a.toNat))) m := by
  have ha : (BitVec.ofNat 128 a.toNat).toNat = a.toNat := ofNat128_toNat_u16 a
  have hc128 : (BitVec.ofNat 128 c).toNat = c :=
    Nat.mod_eq_of_lt (Nat.lt_trans hc (show 65536 < Nat.pow 2 128 by decide))
  have ha_trunc : truncateBits .i16 (BitVec.ofNat 128 a.toNat) = BitVec.ofNat 128 a.toNat := u16_trunc a
  have hc_trunc : truncateBits .i16 (BitVec.ofNat 128 c) = BitVec.ofNat 128 c := by
    apply truncateBits_of_toNat_lt
    rw [hc128]; exact hc
  change CoreCallOutcome.ofExcept
    (if decide (Int.ofNat (truncateBits .i16 (BitVec.ofNat 128 c)).toNat <
                Int.ofNat (truncateBits .i16 (BitVec.ofNat 128 a.toNat)).toNat) then
      .ok (Spec.u16Val a, m)
    else .ok (.scalar ⟨.i16, false, BitVec.ofNat 128 c⟩, m)) = _
  rw [ha_trunc, hc_trunc, ha, hc128]
  unfold Spec.u16Val
  cases hle : Nat.ble a.toNat c with
  | true =>
    have hLe : a.toNat ≤ c := Nat.le_of_ble_eq_true hle
    have hc16 : (BitVec.ofNat 16 c).toNat = c := Nat.mod_eq_of_lt hc
    have hNotLt : ¬ (Int.ofNat c < Int.ofNat a.toNat) := fun h => Nat.not_lt.mpr hLe (Int.ofNat_lt.mp h)
    rw [if_pos hLe, hc16, decide_eq_false hNotLt]
    rfl
  | false =>
    have hGt : c < a.toNat := Nat.lt_of_not_ge (fun h => by rw [Nat.ble_eq_true_of_le h] at hle; cases hle)
    have hNotLe : ¬ (a.toNat ≤ c) := Nat.not_le.mpr hGt
    have ha16 : (BitVec.ofNat 16 a.toNat).toNat = a.toNat := Nat.mod_eq_of_lt a.isLt
    have hLt : Int.ofNat c < Int.ofNat a.toNat := Int.ofNat_lt.mpr hGt
    rw [if_neg hNotLe, ha16, decide_eq_true hLt]
    rfl

private theorem max_mss_correct (mtu : BitVec 16) (isIpv6 : Bool) (cm : CallerMemory)
    (hValid : ValidEntryArgsV2 Captured.body_0 ⟨[Spec.u16Val mtu, .bool isIpv6], cm⟩) :
    WellFormedV2 (entryProgForBody Captured.program 0) ⟨[Spec.u16Val mtu, .bool isIpv6], cm⟩ ∧
    BehaviorV2 (entryProgForBody Captured.program 0) ⟨[Spec.u16Val mtu, .bool isIpv6], cm⟩
      (Spec.expectedReturn mtu isIpv6 cm) := by
  have hCallerValid := hValid.1
  have hArgsMatch := hValid.2.1
  have hRefs := hValid.2.2.1
  have hDisj := hValid.2.2.2.1
  let m0 := entryMemoryWithCaller cm
  have hEntryEq : entryMemoryForArgsV2 cm
      ((Captured.body_0.locals.drop 1).take Captured.body_0.argumentCount)
      [Spec.u16Val mtu, .bool isIpv6] = m0 := by
    apply entryMemoryForArgsV2_eq_entryMemoryWithCaller
    change 1 ≤ (if entryMemory.nextAllocId ≤ maxAllocAndProvId cm.allocations + 1 then
      maxAllocAndProvId cm.allocations + 1 else entryMemory.nextAllocId)
    split
    · exact Nat.succ_le_succ (Nat.zero_le _)
    · rename_i hNotLe
      exact Nat.le_trans (Nat.succ_le_succ (Nat.zero_le _))
        (Nat.le_of_lt (Nat.lt_of_not_ge hNotLe))
  let u : LocalSlot := .immediate none
  let sm : LocalSlot := .immediate (some (Spec.u16Val mtu))
  let sb : LocalSlot := .immediate (some (.bool isIpv6))
  have hInit : initStateV2 (entryProgForBody Captured.program 0)
      ⟨[Spec.u16Val mtu, .bool isIpv6], cm⟩ =
      .ok (stateV2 (frameV2 0 0 0 [u, sm, sb, .dead, .dead, .dead, .dead, .dead]) cm m0) := by
    rw [← hEntryEq]
    exact initStateV2_ok_of (p := entryProgForBody Captured.program 0)
      (q := ⟨[Spec.u16Val mtu, .bool isIpv6], cm⟩) (body := Captured.body_0)
      rfl rfl hCallerValid rfl rfl rfl rfl rfl rfl rfl rfl
      hArgsMatch hRefs hDisj
  -- bb0: storageLive 3; _3 = copy _2; switchInt(move _3) [0: bb4, otherwise: bb1]
  have h0_0 : evalStepV2 (entryProgForBody Captured.program 0)
      (stateV2 (frameV2 0 0 0 [u, sm, sb, .dead, .dead, .dead, .dead, .dead]) cm m0) =
      .step (stateV2 (frameV2 0 0 1 [u, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) :=
    evalStepV2_storageLive rfl rfl rfl rfl rfl rfl rfl
  have h0_1 : evalStepV2 (entryProgForBody Captured.program 0)
      (stateV2 (frameV2 0 0 1 [u, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) =
      .step (stateV2 (frameV2 0 0 2 [u, sm, sb, sb, .dead, .dead, .dead, .dead]) cm m0) := by
    refine evalStepV2_assign_local rfl rfl rfl rfl rfl
      (writePlaceDestV2_immediate_ok (locals := [u, sm, sb, u, .dead, .dead, .dead, .dead]) rfl rfl rfl)
  cases isIpv6 with
  | true =>
    have h0_2 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 0 2 [u, sm, sb, sb, .dead, .dead, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 1 0 [u, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) := rfl
    -- bb1: storageLive 4; storageLive 5; _5 = copy _1; coreCall satSub(_5, 60) -> _4, goto bb2
    have h1_0 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 1 0 [u, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 1 1 [u, sm, sb, u, u, .dead, .dead, .dead]) cm m0) :=
      evalStepV2_storageLive rfl rfl rfl rfl rfl rfl rfl
    have h1_1 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 1 1 [u, sm, sb, u, u, .dead, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 1 2 [u, sm, sb, u, u, u, .dead, .dead]) cm m0) :=
      evalStepV2_storageLive rfl rfl rfl rfl rfl rfl rfl
    have h1_2 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 1 2 [u, sm, sb, u, u, u, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 1 3 [u, sm, sb, u, u, sm, .dead, .dead]) cm m0) :=
      evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok (locals := [u, sm, sb, u, u, u, .dead, .dead]) (u16_checkValV2 mtu) rfl rfl)
    let sub60 : BitVec 16 := BitVec.ofNat 16 (mtu.toNat - 60)
    let ssub60 : LocalSlot := .immediate (some (Spec.u16Val sub60))
    have h1_3 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 1 3 [u, sm, sb, u, u, sm, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 2 0 [u, sm, sb, u, ssub60, u, .dead, .dead]) cm m0) :=
      evalStepV2_coreCall_ok rfl rfl rfl rfl rfl rfl rfl rfl
        (satSub_u16_ok m0 mtu 60 (by decide))
        (by
          unfold writePlaceV2
          exact writePlaceDestV2_immediate_ok
            (locals := [u, sm, sb, u, u, u, .dead, .dead]) (u16_checkValV2 sub60) rfl rfl)
    -- bb2: storageDead 5; coreCall cmpMax(_4, 1220) -> _0, goto bb3
    have h2_0 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 2 0 [u, sm, sb, u, ssub60, u, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 2 1 [u, sm, sb, u, ssub60, .dead, .dead, .dead]) cm m0) :=
      evalStepV2_storageDead rfl rfl rfl rfl rfl rfl rfl
    have hsub60_toNat : sub60.toNat = mtu.toNat - 60 :=
      Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt (Nat.sub_le _ _) mtu.isLt)
    let res6 : BitVec 16 := BitVec.ofNat 16 (Spec.expectedMssNat mtu.toNat true)
    let sres6 : LocalSlot := .immediate (some (Spec.u16Val res6))
    have hmax6 : execCoreCallOpWithMemOutcome m0 (.cmpMax .i16 false)
        [(.int .i16 false, Spec.u16Val sub60),
         (.int .i16 false, .scalar ⟨.i16, false, BitVec.ofNat 128 1220⟩)]
        (.int .i16 false) = .ok (Spec.u16Val res6) m0 := by
      have h := cmpMax_u16_ok m0 sub60 1220 (by decide)
      rw [hsub60_toNat] at h
      exact h
    have h2_1 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 2 1 [u, sm, sb, u, ssub60, .dead, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 3 0 [sres6, sm, sb, u, u, .dead, .dead, .dead]) cm m0) :=
      evalStepV2_coreCall_ok rfl rfl rfl rfl rfl rfl rfl rfl
        hmax6
        (by
          unfold writePlaceV2
          exact writePlaceDestV2_immediate_ok
            (locals := [u, sm, sb, u, u, .dead, .dead, .dead]) (u16_checkValV2 res6) rfl rfl)
    -- bb3: storageDead 4; goto bb7
    have h3_0 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 3 0 [sres6, sm, sb, u, u, .dead, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 3 1 [sres6, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) :=
      evalStepV2_storageDead rfl rfl rfl rfl rfl rfl rfl
    have h3_1 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 3 1 [sres6, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 7 0 [sres6, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) :=
      evalStepV2_goto rfl rfl rfl rfl rfl
    -- bb7: storageDead 3; return_
    have h7_0 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 7 0 [sres6, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 7 1 [sres6, sm, sb, .dead, .dead, .dead, .dead, .dead]) cm m0) :=
      evalStepV2_storageDead rfl rfl rfl rfl rfl rfl rfl
    have h7_1 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 7 1 [sres6, sm, sb, .dead, .dead, .dead, .dead, .dead]) cm m0) =
        .done (Spec.expectedReturn mtu true cm) := by
      change StepResult.done (TerminalOut.returned
        ⟨Spec.u16Val res6, extractReturnMemoryV2 cm m0 _⟩) = _
      rw [extractReturnMemoryV2_entry_eq _ hCallerValid]
      rfl
    exact wellFormed_and_behaviorV2_of_runsV2 hInit
      (runsV2_step h0_0 (runsV2_step h0_1 (runsV2_step h0_2
        (runsV2_step h1_0 (runsV2_step h1_1 (runsV2_step h1_2 (runsV2_step h1_3
          (runsV2_step h2_0 (runsV2_step h2_1
            (runsV2_step h3_0 (runsV2_step h3_1
              (runsV2_step h7_0 (runsV2_done h7_1 rfl)))))))))))))
  | false =>
    have h0_2 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 0 2 [u, sm, sb, sb, .dead, .dead, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 4 0 [u, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) := rfl
    -- bb4: storageLive 6; storageLive 7; _7 = copy _1; coreCall satSub(_7, 40) -> _6, goto bb5
    have h4_0 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 4 0 [u, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 4 1 [u, sm, sb, u, .dead, .dead, u, .dead]) cm m0) :=
      evalStepV2_storageLive rfl rfl rfl rfl rfl rfl rfl
    have h4_1 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 4 1 [u, sm, sb, u, .dead, .dead, u, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 4 2 [u, sm, sb, u, .dead, .dead, u, u]) cm m0) :=
      evalStepV2_storageLive rfl rfl rfl rfl rfl rfl rfl
    have h4_2 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 4 2 [u, sm, sb, u, .dead, .dead, u, u]) cm m0) =
        .step (stateV2 (frameV2 0 4 3 [u, sm, sb, u, .dead, .dead, u, sm]) cm m0) :=
      evalStepV2_assign_local rfl rfl rfl rfl rfl
        (writePlaceDestV2_immediate_ok (locals := [u, sm, sb, u, .dead, .dead, u, u]) (u16_checkValV2 mtu) rfl rfl)
    let sub40 : BitVec 16 := BitVec.ofNat 16 (mtu.toNat - 40)
    let ssub40 : LocalSlot := .immediate (some (Spec.u16Val sub40))
    have h4_3 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 4 3 [u, sm, sb, u, .dead, .dead, u, sm]) cm m0) =
        .step (stateV2 (frameV2 0 5 0 [u, sm, sb, u, .dead, .dead, ssub40, u]) cm m0) :=
      evalStepV2_coreCall_ok rfl rfl rfl rfl rfl rfl rfl rfl
        (satSub_u16_ok m0 mtu 40 (by decide))
        (by
          unfold writePlaceV2
          exact writePlaceDestV2_immediate_ok
            (locals := [u, sm, sb, u, .dead, .dead, u, u]) (u16_checkValV2 sub40) rfl rfl)
    -- bb5: storageDead 7; coreCall cmpMax(_6, 536) -> _0, goto bb6
    have h5_0 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 5 0 [u, sm, sb, u, .dead, .dead, ssub40, u]) cm m0) =
        .step (stateV2 (frameV2 0 5 1 [u, sm, sb, u, .dead, .dead, ssub40, .dead]) cm m0) :=
      evalStepV2_storageDead rfl rfl rfl rfl rfl rfl rfl
    have hsub40_toNat : sub40.toNat = mtu.toNat - 40 :=
      Nat.mod_eq_of_lt (Nat.lt_of_le_of_lt (Nat.sub_le _ _) mtu.isLt)
    let res4 : BitVec 16 := BitVec.ofNat 16 (Spec.expectedMssNat mtu.toNat false)
    let sres4 : LocalSlot := .immediate (some (Spec.u16Val res4))
    have hmax4 : execCoreCallOpWithMemOutcome m0 (.cmpMax .i16 false)
        [(.int .i16 false, Spec.u16Val sub40),
         (.int .i16 false, .scalar ⟨.i16, false, BitVec.ofNat 128 536⟩)]
        (.int .i16 false) = .ok (Spec.u16Val res4) m0 := by
      have h := cmpMax_u16_ok m0 sub40 536 (by decide)
      rw [hsub40_toNat] at h
      exact h
    have h5_1 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 5 1 [u, sm, sb, u, .dead, .dead, ssub40, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 6 0 [sres4, sm, sb, u, .dead, .dead, u, .dead]) cm m0) :=
      evalStepV2_coreCall_ok rfl rfl rfl rfl rfl rfl rfl rfl
        hmax4
        (by
          unfold writePlaceV2
          exact writePlaceDestV2_immediate_ok
            (locals := [u, sm, sb, u, .dead, .dead, u, .dead]) (u16_checkValV2 res4) rfl rfl)
    -- bb6: storageDead 6; goto bb7
    have h6_0 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 6 0 [sres4, sm, sb, u, .dead, .dead, u, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 6 1 [sres4, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) :=
      evalStepV2_storageDead rfl rfl rfl rfl rfl rfl rfl
    have h6_1 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 6 1 [sres4, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 7 0 [sres4, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) :=
      evalStepV2_goto rfl rfl rfl rfl rfl
    -- bb7: storageDead 3; return_
    have h7_0 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 7 0 [sres4, sm, sb, u, .dead, .dead, .dead, .dead]) cm m0) =
        .step (stateV2 (frameV2 0 7 1 [sres4, sm, sb, .dead, .dead, .dead, .dead, .dead]) cm m0) :=
      evalStepV2_storageDead rfl rfl rfl rfl rfl rfl rfl
    have h7_1 : evalStepV2 (entryProgForBody Captured.program 0)
        (stateV2 (frameV2 0 7 1 [sres4, sm, sb, .dead, .dead, .dead, .dead, .dead]) cm m0) =
        .done (Spec.expectedReturn mtu false cm) := by
      change StepResult.done (TerminalOut.returned
        ⟨Spec.u16Val res4, extractReturnMemoryV2 cm m0 _⟩) = _
      rw [extractReturnMemoryV2_entry_eq _ hCallerValid]
      rfl
    exact wellFormed_and_behaviorV2_of_runsV2 hInit
      (runsV2_step h0_0 (runsV2_step h0_1 (runsV2_step h0_2
        (runsV2_step h4_0 (runsV2_step h4_1 (runsV2_step h4_2 (runsV2_step h4_3
          (runsV2_step h5_0 (runsV2_step h5_1
            (runsV2_step h6_0 (runsV2_step h6_1
              (runsV2_step h7_0 (runsV2_done h7_1 rfl)))))))))))))

public theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, ?_⟩
  · intro defId body hFound
    cases defId with
    | zero =>
      have hEq : Captured.body_0 = body := Option.some.inj hFound
      subst hEq
      refine ⟨hFound, rfl, fun q hValid _ => ?_⟩
      cases q with
      | mk args cm =>
        have hArgsMatch := hValid.2.1
        cases args with
        | nil => cases hArgsMatch
        | cons v0 rest =>
          cases rest with
          | nil =>
            change (checkValV2 v0 (.int .i16 false) && false) = true at hArgsMatch
            cases hv0 : checkValV2 v0 (.int .i16 false) <;> (rw [hv0] at hArgsMatch; cases hArgsMatch)
          | cons v1 rest2 =>
            cases rest2 with
            | nil =>
              change (checkValV2 v0 (.int .i16 false) && (checkValV2 v1 .bool && true)) = true at hArgsMatch
              cases hv0 : checkValV2 v0 (.int .i16 false) with
              | false => rw [hv0] at hArgsMatch; cases hArgsMatch
              | true =>
                cases hv1 : checkValV2 v1 .bool with
                | false => rw [hv0, hv1] at hArgsMatch; cases hArgsMatch
                | true =>
                  obtain ⟨mtu, rfl⟩ := scalar_u16_of_checkValV2 v0 hv0
                  obtain ⟨b, rfl⟩ := bool_of_checkValV2 v1 hv1
                  exact (max_mss_correct mtu b cm hValid).1
            | cons _ _ =>
              change (checkValV2 v0 (.int .i16 false) && (checkValV2 v1 .bool && false)) = true at hArgsMatch
              cases hv0 : checkValV2 v0 (.int .i16 false) <;> cases hv1 : checkValV2 v1 .bool <;>
                (rw [hv0, hv1] at hArgsMatch; cases hArgsMatch)
    | succ _ => cases hFound
  · intro mtu isIpv6 cm
    dsimp only
    intro hValid
    exact (max_mss_correct mtu isIpv6 cm hValid).2

end Proof
