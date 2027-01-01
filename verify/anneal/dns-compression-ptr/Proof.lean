module
prelude
import Init.Data.BitVec.Lemmas
import Init.Data.Nat.Lemmas
import Init.Data.Nat.Bitwise.Lemmas
import Init.Omega
import Spec
public import Expected
import Anneal.MirWp
import Anneal.MirWp.Scalars
import Anneal.MirWp.Reflection

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp Anneal.Framework.StepWp

private theorem ofNat128_toNat_u8 (x : BitVec 8) :
    (BitVec.ofNat 128 x.toNat).toNat = x.toNat :=
  Nat.mod_eq_of_lt (Nat.lt_trans x.isLt (by decide))

private theorem ofNat128_toNat_u16 (x : BitVec 16) :
    (BitVec.ofNat 128 x.toNat).toNat = x.toNat :=
  Nat.mod_eq_of_lt (Nat.lt_trans x.isLt (by decide))

private theorem u8_lt_mod (x : BitVec 8) :
    (BitVec.ofNat 128 x.toNat).toNat < intWidthModulus .i8 := by
  rw [ofNat128_toNat_u8]; exact x.isLt

private theorem u16_lt_mod (x : BitVec 16) :
    (BitVec.ofNat 128 x.toNat).toNat < intWidthModulus .i16 := by
  rw [ofNat128_toNat_u16]; exact x.isLt

private theorem u8_trunc (x : BitVec 8) :
    truncateBits .i8 (BitVec.ofNat 128 x.toNat) = BitVec.ofNat 128 x.toNat :=
  truncateBits_of_toNat_lt (u8_lt_mod x)

private theorem u16_trunc (x : BitVec 16) :
    truncateBits .i16 (BitVec.ofNat 128 x.toNat) = BitVec.ofNat 128 x.toNat :=
  truncateBits_of_toNat_lt (u16_lt_mod x)

private theorem u8_checkVal (x : BitVec 8) :
    checkVal (Spec.u8Val x) (.int .i8 false) = true :=
  checkVal_int_iff.mpr ⟨BitVec.ofNat 128 x.toNat, rfl, u8_trunc x⟩

private theorem u16_checkVal (x : BitVec 16) :
    checkVal (Spec.u16Val x) (.int .i16 false) = true :=
  checkVal_int_iff.mpr ⟨BitVec.ofNat 128 x.toNat, rfl, u16_trunc x⟩

private theorem u8_decode (x : BitVec 8) :
    decodeScalar ⟨.i8, false, BitVec.ofNat 128 x.toNat⟩ = Int.ofNat x.toNat := by
  unfold decodeScalar
  rw [u8_trunc x]
  dsimp only
  rw [ofNat128_toNat_u8 x]
  rfl

private theorem u16_decode (x : BitVec 16) :
    decodeScalar ⟨.i16, false, BitVec.ofNat 128 x.toNat⟩ = Int.ofNat x.toNat := by
  unfold decodeScalar
  rw [u16_trunc x]
  dsimp only
  rw [ofNat128_toNat_u16 x]
  rfl


private theorem decide_int_ge (a b : Nat) :
    decide (Int.ofNat a ≥ Int.ofNat b) = decide (a ≥ b) := by
  cases Nat.lt_or_ge a b with
  | inl h =>
    have h1 : ¬ Int.ofNat a ≥ Int.ofNat b := by change ¬ (a : Int) ≥ (b : Int); omega
    have h2 : ¬ a ≥ b := by omega
    simp [h2]
  | inr h =>
    simp [h]

private theorem decide_int_lt (a b : Nat) :
    decide (Int.ofNat a < Int.ofNat b) = decide (a < b) := by
  cases Nat.lt_or_ge a b with
  | inl h =>
    simp [h]
  | inr h =>
    have h2 : ¬ a < b := by omega
    simp [h2]

private theorem const_i8_192 : evalConstLit (.int .i8 false) (.scalar (BitVec.ofNat 128 192)) = .ok (.scalar ⟨.i8, false, BitVec.ofNat 128 192⟩) := rfl
private theorem const_i8_16 : evalConstLit (.int .i8 false) (.scalar (BitVec.ofNat 128 16)) = .ok (.scalar ⟨.i8, false, BitVec.ofNat 128 16⟩) := rfl
private theorem const_i8_63 : evalConstLit (.int .i8 false) (.scalar (BitVec.ofNat 128 63)) = .ok (.scalar ⟨.i8, false, BitVec.ofNat 128 63⟩) := rfl
private theorem const_i32s_8 : evalConstLit (.int .i32 true) (.scalar (BitVec.ofNat 128 8)) = .ok (.scalar ⟨.i32, true, BitVec.ofNat 128 8⟩) := rfl
private theorem const_i16_12 : evalConstLit (.int .i16 false) (.scalar (BitVec.ofNat 128 12)) = .ok (.scalar ⟨.i16, false, BitVec.ofNat 128 12⟩) := rfl

-- Finite bounded checker for `u8` (256 values) discharging bit-tag lemmas by `rfl`.
private def natAllFrom (lo : Nat) : Nat → (Nat → Bool) → Bool
  | 0, _ => true
  | len + 1, f => f lo && natAllFrom (lo + 1) len f

private theorem natAllFrom_sound {f : Nat → Bool} :
    ∀ {len lo : Nat}, natAllFrom lo len f = true →
      ∀ {i : Nat}, lo ≤ i → i < lo + len → f i = true
  | 0, lo, _, _, hle, hlt => absurd (Nat.lt_of_le_of_lt hle hlt) (Nat.lt_irrefl lo)
  | len + 1, lo, h, i, hle, hlt => by
    change (f lo && natAllFrom (lo + 1) len f) = true at h
    cases hf : f lo with
    | false => rw [hf] at h; cases h
    | true =>
      rw [hf] at h
      cases Nat.eq_or_lt_of_le hle with
      | inl heq => rw [← heq]; exact hf
      | inr hgt => exact natAllFrom_sound h hgt (by omega)

private def checkTag192 (n : Nat) : Bool :=
  (Nat.land n 192 == 192) == decide (192 ≤ n)

private theorem checkTag192_0 : natAllFrom 0 64 checkTag192 = true := rfl
private theorem checkTag192_64 : natAllFrom 64 64 checkTag192 = true := rfl
private theorem checkTag192_128 : natAllFrom 128 64 checkTag192 = true := rfl
private theorem checkTag192_192 : natAllFrom 192 64 checkTag192 = true := rfl

private theorem hi_and_192_eq (hi : BitVec 8) :
    (Nat.land hi.toNat 192 == 192) = decide (192 ≤ hi.toNat) := by
  have hchk : checkTag192 hi.toNat = true := by
    cases Nat.lt_or_ge hi.toNat 128 with
    | inl h128 =>
      cases Nat.lt_or_ge hi.toNat 64 with
      | inl h64 => exact natAllFrom_sound checkTag192_0 (Nat.zero_le _) h64
      | inr h64 => exact natAllFrom_sound checkTag192_64 h64 h128
    | inr h128 =>
      cases Nat.lt_or_ge hi.toNat 192 with
      | inl h192 => exact natAllFrom_sound checkTag192_128 h128 h192
      | inr h192 => exact natAllFrom_sound checkTag192_192 h192 hi.isLt
  exact beq_iff_eq.mp hchk

private theorem hi_and_63_eq (hi : BitVec 8) :
    Nat.land hi.toNat 63 = hi.toNat % 64 :=
  Nat.and_two_pow_sub_one_eq_mod hi.toNat 6

private theorem ptr_or_eq (hi lo : BitVec 8) :
    Nat.lor (Nat.shiftLeft (hi.toNat % 64) 8) lo.toNat = (hi.toNat % 64) * 256 + lo.toNat := by
  apply Nat.eq_of_testBit_eq
  intro k
  change (((hi.toNat % 64) <<< 8) ||| lo.toNat).testBit k = _
  rw [Nat.testBit_or, Nat.testBit_shiftLeft]
  have hadd : (hi.toNat % 64) * 256 + lo.toNat = 2 ^ 8 * (hi.toNat % 64) + lo.toNat := by omega
  rw [hadd, Nat.testBit_two_pow_mul_add _ lo.isLt]
  cases Nat.lt_or_ge k 8 with
  | inl hk =>
    have hge : decide (8 ≤ k) = false := decide_eq_false (by omega)
    simp [hk, hge]
  | inr hk =>
    have hge : decide (8 ≤ k) = true := decide_eq_true hk
    have hlo : lo.toNat.testBit k = false :=
      Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le lo.isLt (Nat.pow_le_pow_right (by decide) hk))
    have hnlt : ¬ k < 8 := by omega
    simp [hnlt, hge, hlo]

private theorem exec_step {p : Program} {post : TerminalOut → Prop} {fuel : Nat} {s s' : State}
    (hstep : evalStep p 0 s = .step s')
    (hrest : execState p fuel s' post) :
    execState p (fuel + 1) s post := by
  unfold execState execOutcomeState execStepOutcome at hrest ⊢
  rw [execStepPred_succ_iff, hstep]
  exact hrest

private theorem exec_done {p : Program} {post : TerminalOut → Prop} {fuel : Nat} {s : State} {out : TerminalOut}
    (hdone : evalStep p 0 s = .done out)
    (hpost : post out) :
    execState p (fuel + 1) s post := by
  unfold execState execOutcomeState execStepOutcome
  rw [execStepPred_succ_iff, hdone]
  exact hpost

private theorem exec_mono {p : Program} {post : TerminalOut → Prop} {s : State} :
    ∀ {f1 f2 : Nat}, f1 ≤ f2 → execState p f1 s post → execState p f2 s post := by
  intro f1 f2 hle h
  induction f1 generalizing f2 s with
  | zero =>
    unfold execState execOutcomeState execStepOutcome at h
    cases h
  | succ n ih =>
    cases f2 with
    | zero => omega
    | succ m =>
      unfold execState execOutcomeState execStepOutcome at h ⊢
      rw [execStepPred_succ_iff] at h ⊢
      cases hs : evalStep p 0 s with
      | done out => rw [hs] at h; exact h
      | step s' => rw [hs] at h; exact ih (Nat.le_of_succ_le_succ hle) h
      | fault _ => rw [hs] at h; cases h

-- Compact state constructor for the 28 locals of `checked_compression_target`.
-- Locals 9, 13, 27 are `never` locals without storage annotations, so they remain `.immediate none`.
private noncomputable abbrev S28 (bb stmt : Nat)
    (l0 l1 l2 l3 l4 l5 l6 l7 l8 _l9 l10 l11 l12 _l13 l14 l15 l16 l17 l18 l19 l20 l21 l22 l23 l24 l25 l26 : LocalSlot) : State :=
  mkState bb stmt [l0, l1, l2, l3, l4, l5, l6, l7, l8, .immediate none, l10, l11, l12, .immediate none, l14, l15, l16, l17, l18, l19, l20, l21, l22, l23, l24, l25, l26, .immediate none] 0

private theorem exec_bb10 (out : BitVec 16)
    (l1 l2 l3 l4 l5 l6 l7 l8 l9 l10 l11 l12 l13 l14 l15 l16 l17 l18 l19 l20 l21 l22 l23 l24 l25 l26 : LocalSlot) :
    execState (entryProgForBody Captured.program 0) 1
      (S28 10 0 (.immediate (some (Spec.u16Val out)))
        l1 l2 l3 l4 l5 l6 l7 l8 l9 l10 l11 l12 l13 l14 l15 l16 l17 l18 l19 l20 l21 l22 l23 l24 l25 l26)
      (fun o => o = .returned ⟨Spec.u16Val out, ⟨[]⟩⟩) :=
  exec_done (post := fun o => o = .returned ⟨Spec.u16Val out, ⟨[]⟩⟩)
    (out := .returned ⟨Spec.u16Val out, ⟨[]⟩⟩) (by rfl) rfl

private theorem execution (hi lo : BitVec 8) (pos : BitVec 16) (jumps : BitVec 8) :
    execProg (entryProgForBody Captured.program 0) 80
      { args := [Spec.u8Val hi, Spec.u8Val lo, Spec.u16Val pos, Spec.u8Val jumps] }
      (fun outcome => outcome = Spec.expectedReturn hi lo pos jumps) := by
  have hValidArgs : ValidEntryArgs Captured.body_0
      [Spec.u8Val hi, Spec.u8Val lo, Spec.u16Val pos, Spec.u8Val jumps] := by
    change (checkVal (Spec.u8Val hi) (.int .i8 false) &&
      (checkVal (Spec.u8Val lo) (.int .i8 false) &&
      (checkVal (Spec.u16Val pos) (.int .i16 false) &&
      (checkVal (Spec.u8Val jumps) (.int .i8 false) && true)))) = true
    rw [u8_checkVal hi, u8_checkVal lo, u16_checkVal pos, u8_checkVal jumps]
    rfl
  have hInit := initState_eq_ok
    (p := entryProgForBody Captured.program 0)
    (body := Captured.body_0)
    (args := [Spec.u8Val hi, Spec.u8Val lo, Spec.u16Val pos, Spec.u8Val jumps])
    rfl rfl hValidArgs
  have hhi := u8_checkVal hi
  have hlo := u8_checkVal lo
  have hpos := u16_checkVal pos
  have hjumps := u8_checkVal jumps
  let u : LocalSlot := .immediate none
  let d : LocalSlot := .dead
  let s0 : LocalSlot := .immediate (some (Spec.u16Val 0#16))
  let shi : LocalSlot := .immediate (some (Spec.u8Val hi))
  let slo : LocalSlot := .immediate (some (Spec.u8Val lo))
  let spos : LocalSlot := .immediate (some (Spec.u16Val pos))
  let sj : LocalSlot := .immediate (some (Spec.u8Val jumps))
  let sunit : LocalSlot := .immediate (some .unit)
  -- Helper values
  let hi192 : BitVec 8 := BitVec.ofNat 8 (Nat.land hi.toNat 192)
  have hhi192_lt : Nat.land hi.toNat 192 < 256 := by
    change (hi.toNat &&& 192) < 256
    have h := Nat.and_le_left (n := hi.toNat) (m := 192)
    have := hi.isLt
    omega
  have hhi192_toNat : hi192.toNat = Nat.land hi.toNat 192 := Nat.mod_eq_of_lt hhi192_lt
  let shi192 : LocalSlot := .immediate (some (Spec.u8Val hi192))
  have hcv_hi192 := u8_checkVal hi192
  have hand192 : evalBinOp .bitAnd (Spec.u8Val hi) (.scalar ⟨.i8, false, BitVec.ofNat 128 192⟩) =
      .ok (Spec.u8Val hi192) := by
    unfold Spec.u8Val
    rw [evalBinOp_bitAnd_eq .i8 false (BitVec.ofNat 128 hi.toNat) (BitVec.ofNat 128 192)
      (u8_lt_mod hi) (by decide)]
    rw [ofNat128_toNat_u8 hi]
    have h192 : (BitVec.ofNat 128 192).toNat = 192 := by decide
    rw [h192, ← hhi192_toNat, u8_trunc hi192]
  let bTag : Bool := !(hi192.toNat == 192)
  have hne192 : evalBinOp .ne (Spec.u8Val hi192) (.scalar ⟨.i8, false, BitVec.ofNat 128 192⟩) =
      .ok (.bool bTag) := by
    unfold Spec.u8Val
    rw [(evalBinOp_cmp_eq .i8 false (BitVec.ofNat 128 hi192.toNat) (BitVec.ofNat 128 192)).2.1]
    rw [u8_decode hi192]
    have hd192 : decodeScalar ⟨.i8, false, BitVec.ofNat 128 192⟩ = Int.ofNat 192 := by decide
    rw [hd192]
    have hbeq : (Int.ofNat hi192.toNat != Int.ofNat 192) = bTag := by
      cases hq : (hi192.toNat == 192) with
      | true =>
        have heq : hi192.toNat = 192 := beq_iff_eq.mp hq
        simp [bTag, heq]
      | false =>
        have hne : hi192.toNat ≠ 192 := fun h => by rw [h, beq_self_eq_true] at hq; cases hq
        have hneq : (Int.ofNat hi192.toNat == Int.ofNat 192) = false := by
          cases h : (Int.ofNat hi192.toNat == Int.ofNat 192) with
          | false => rfl
          | true => exact absurd (Int.ofNat.inj (beq_iff_eq.mp h)) hne
        dsimp only [bTag, bne]
        rw [hq, hneq]
    rw [hbeq]
  let sbTag : LocalSlot := .immediate (some (.bool bTag))
  unfold execProg
  rw [hInit]
  dsimp only
  change execState (entryProgForBody Captured.program 0) 80
    (S28 0 0 u shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) _
  -- BB0: 0..3 storageLive 5,6,7,8
  apply exec_step (s' := S28 0 1 u shi slo spos sj sunit d d d d d d d d d d d d d d d d d d d d d) (by rfl)
  apply exec_step (s' := S28 0 2 u shi slo spos sj sunit u d d d d d d d d d d d d d d d d d d d d) (by rfl)
  apply exec_step (s' := S28 0 3 u shi slo spos sj sunit u u d d d d d d d d d d d d d d d d d d d) (by rfl)
  apply exec_step (s' := S28 0 4 u shi slo spos sj sunit u u u d d d d d d d d d d d d d d d d d d) (by rfl)
  -- BB0: 4: L8 := copy L1
  apply exec_step (s' := S28 0 5 u shi slo spos sj sunit u u shi d d d d d d d d d d d d d d d d d d) (by
    unfold evalStep
    dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
      activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
      evalRvalue, evalOperandToSlot, writePlace, shi, u, d]
    simp only [List.isEmpty, Bool.false_eq_true, ite_false, MirTy.beq, IntWidth.beq,
      beq_self_eq_true, Bool.true_and, Bool.not_true, hhi, Trusted.MirSemantics.getElem?, setElem?])
  -- BB0: 5: L7 := bitAnd (move L8) 192
  apply exec_step (s' := S28 0 6 u shi slo spos sj sunit u shi192 u d d d d d d d d d d d d d d d d d d) (by
    unfold evalStep
    dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
      activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
      evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy,
      shi, shi192, u, d]
    simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
      Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
    simp only [const_i8_192, Bool.not_true, Bool.false_eq_true, ite_false]; rw [hand192]
    dsimp only [writePlace, List.append]
    simp only [hcv_hi192, Bool.not_true, Bool.false_eq_true, ite_false,
      Trusted.MirSemantics.getElem?, setElem?])
  -- BB0: 6: storageDead 8
  apply exec_step (s' := S28 0 7 u shi slo spos sj sunit u shi192 d d d d d d d d d d d d d d d d d d d) (by rfl)
  -- BB0: 7: L6 := ne (move L7) 192
  apply exec_step (s' := S28 0 8 u shi slo spos sj sunit sbTag u d d d d d d d d d d d d d d d d d d d) (by
    unfold evalStep
    dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
      activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
      evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy,
      shi192, sbTag, u, d]
    simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
      Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
    simp only [const_i8_192, Bool.not_true, Bool.false_eq_true, ite_false]; rw [hne192]
    dsimp only [writePlace, checkVal, Val.ty?, MirTy.beq, List.append]
    simp only [Bool.not_true, Bool.false_eq_true, ite_false,
      Trusted.MirSemantics.getElem?, setElem?])
  -- BB0 terminator: switchInt L6 [0 -> BB2] default BB1
  cases hbTag : bTag with
  | true =>
    have hNotTag : ¬ 192 ≤ hi.toNat := by
      have h1 := hi_and_192_eq hi
      have h2 : (Nat.land hi.toNat 192 == 192) = false := by
        dsimp only [bTag] at hbTag
        rw [hhi192_toNat] at hbTag
        cases hq : (Nat.land hi.toNat 192 == 192) with
        | false => rfl
        | true => rw [hq] at hbTag; cases hbTag
      rw [h2] at h1
      intro hle
      rw [decide_eq_true hle] at h1
      cases h1
    have hSpec0 : Spec.expectedReturn hi lo pos jumps = .returned ⟨Spec.u16Val 0#16, ⟨[]⟩⟩ := by
      unfold Spec.expectedReturn Spec.expectedTargetNat
      have hf : ¬ (192 ≤ hi.toNat ∧ jumps.toNat < 16 ∧
          12 ≤ hi.toNat % 64 * 256 + lo.toNat ∧ hi.toNat % 64 * 256 + lo.toNat < pos.toNat) :=
        fun h => hNotTag h.1
      simp [hf]
    rw [hSpec0]
    -- switchInt true -> BB1
    apply exec_step (s' := S28 1 0 u shi slo spos sj sunit u u d d d d d d d d d d d d d d d d d d d) (by
      unfold evalStep
      dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
        activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalTerminator,
        evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy, sbTag, u, d]
      rw [hbTag]
      rfl)
    -- BB1: storageDead 7; L0 := 0; storageDead 6; storageDead 5; goto 10
    apply exec_step (s' := S28 1 1 u shi slo spos sj sunit u d d d d d d d d d d d d d d d d d d d d) (by rfl)
    apply exec_step (s' := S28 1 2 s0 shi slo spos sj sunit u d d d d d d d d d d d d d d d d d d d d) (by rfl)
    apply exec_step (s' := S28 1 3 s0 shi slo spos sj sunit d d d d d d d d d d d d d d d d d d d d d) (by rfl)
    apply exec_step (s' := S28 1 4 s0 shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) (by rfl)
    apply exec_step (s' := S28 10 0 s0 shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) (by rfl)
    exact exec_mono (by decide) (exec_bb10 0#16 _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _)
  | false =>
    have hTag : 192 ≤ hi.toNat := by
      have h1 := hi_and_192_eq hi
      have h2 : (Nat.land hi.toNat 192 == 192) = true := by
        dsimp only [bTag] at hbTag
        rw [hhi192_toNat] at hbTag
        cases hq : (Nat.land hi.toNat 192 == 192) with
        | true => rfl
        | false => rw [hq] at hbTag; cases hbTag
      rw [h2] at h1
      exact of_decide_eq_true h1.symm
    -- switchInt false -> BB2
    apply exec_step (s' := S28 2 0 u shi slo spos sj sunit u u d d d d d d d d d d d d d d d d d d d) (by
      unfold evalStep
      dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
        activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalTerminator,
        evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy, sbTag, u, d]
      rw [hbTag]
      rfl)
    -- BB2: 0..6: dead 7, L5 := (), dead 6, dead 5, live 10, 11, 12
    apply exec_step (s' := S28 2 1 u shi slo spos sj sunit u d d d d d d d d d d d d d d d d d d d d) (by rfl)
    apply exec_step (s' := S28 2 2 u shi slo spos sj sunit u d d d d d d d d d d d d d d d d d d d d) (by rfl)
    apply exec_step (s' := S28 2 3 u shi slo spos sj sunit d d d d d d d d d d d d d d d d d d d d d) (by rfl)
    apply exec_step (s' := S28 2 4 u shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) (by rfl)
    apply exec_step (s' := S28 2 5 u shi slo spos sj d d d d d sunit d d d d d d d d d d d d d d d d) (by rfl)
    apply exec_step (s' := S28 2 6 u shi slo spos sj d d d d d sunit u d d d d d d d d d d d d d d d) (by rfl)
    apply exec_step (s' := S28 2 7 u shi slo spos sj d d d d d sunit u u d d d d d d d d d d d d d d) (by rfl)
    -- BB2: 7: L12 := copy L4
    apply exec_step (s' := S28 2 8 u shi slo spos sj d d d d d sunit u sj d d d d d d d d d d d d d d) (by
      unfold evalStep
      dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
        activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
        evalRvalue, evalOperandToSlot, writePlace, sj, u, d]
      simp only [List.isEmpty, Bool.false_eq_true, ite_false, MirTy.beq, IntWidth.beq,
        beq_self_eq_true, Bool.true_and, Bool.not_true, hjumps, Trusted.MirSemantics.getElem?, setElem?])
    -- BB2: 8: L11 := ge (move L12) 16
    let bJumps : Bool := decide (jumps.toNat ≥ 16)
    have hge16 : evalBinOp .ge (Spec.u8Val jumps) (.scalar ⟨.i8, false, BitVec.ofNat 128 16⟩) =
        .ok (.bool bJumps) := by
      unfold Spec.u8Val
      rw [(evalBinOp_cmp_eq .i8 false (BitVec.ofNat 128 jumps.toNat) (BitVec.ofNat 128 16)).2.2.2.2.2]
      rw [u8_decode jumps]
      have hd16 : decodeScalar ⟨.i8, false, BitVec.ofNat 128 16⟩ = Int.ofNat 16 := by decide
      rw [hd16, decide_int_ge]
    let sbJ : LocalSlot := .immediate (some (.bool bJumps))
    apply exec_step (s' := S28 2 9 u shi slo spos sj d d d d d sunit sbJ u d d d d d d d d d d d d d d) (by
      unfold evalStep
      dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
        activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
        evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy,
        sj, sbJ, u, d]
      simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
        Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
      simp only [const_i8_16, Bool.not_true, Bool.false_eq_true, ite_false]; rw [hge16]
      dsimp only [writePlace, checkVal, Val.ty?, MirTy.beq, List.append]
      simp only [Bool.not_true, Bool.false_eq_true, ite_false,
        Trusted.MirSemantics.getElem?, setElem?])
    cases hbJ : bJumps with
    | true =>
      have hGe16 : 16 ≤ jumps.toNat := of_decide_eq_true hbJ
      have hSpec0 : Spec.expectedReturn hi lo pos jumps = .returned ⟨Spec.u16Val 0#16, ⟨[]⟩⟩ := by
        unfold Spec.expectedReturn Spec.expectedTargetNat
        have hf : ¬ (192 ≤ hi.toNat ∧ jumps.toNat < 16 ∧
            12 ≤ hi.toNat % 64 * 256 + lo.toNat ∧ hi.toNat % 64 * 256 + lo.toNat < pos.toNat) := by
          omega
        simp [hf]
      rw [hSpec0]
      -- switchInt true -> BB3
      apply exec_step (s' := S28 3 0 u shi slo spos sj d d d d d sunit u u d d d d d d d d d d d d d d) (by
        unfold evalStep
        dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
          activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalTerminator,
          evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy, sbJ, u, d]
        rw [hbJ]
        rfl)
      apply exec_step (s' := S28 3 1 u shi slo spos sj d d d d d sunit u d d d d d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 3 2 s0 shi slo spos sj d d d d d sunit u d d d d d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 3 3 s0 shi slo spos sj d d d d d sunit d d d d d d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 3 4 s0 shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 10 0 s0 shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) (by rfl)
      exact exec_mono (by decide) (exec_bb10 0#16 _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _)
    | false =>
      have hLt16 : jumps.toNat < 16 := Nat.lt_of_not_ge (of_decide_eq_false hbJ)
      -- switchInt false -> BB4
      apply exec_step (s' := S28 4 0 u shi slo spos sj d d d d d sunit u u d d d d d d d d d d d d d d) (by
        unfold evalStep
        dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
          activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalTerminator,
          evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy, sbJ, u, d]
        rw [hbJ]
        rfl)
      -- BB4: 0..8: dead 12, L10 := (), dead 11, dead 10, live 14,15,16,17,18
      apply exec_step (s' := S28 4 1 u shi slo spos sj d d d d d sunit u d d d d d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 4 2 u shi slo spos sj d d d d d sunit u d d d d d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 4 3 u shi slo spos sj d d d d d sunit d d d d d d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 4 4 u shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 4 5 u shi slo spos sj d d d d d d d d d u d d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 4 6 u shi slo spos sj d d d d d d d d d u u d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 4 7 u shi slo spos sj d d d d d d d d d u u u d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 4 8 u shi slo spos sj d d d d d d d d d u u u u d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 4 9 u shi slo spos sj d d d d d d d d d u u u u u d d d d d d d d) (by rfl)
      -- BB4: 9: L18 := copy L1
      apply exec_step (s' := S28 4 10 u shi slo spos sj d d d d d d d d d u u u u shi d d d d d d d d) (by
        unfold evalStep
        dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
          activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
          evalRvalue, evalOperandToSlot, writePlace, shi, u, d]
        simp only [List.isEmpty, Bool.false_eq_true, ite_false, MirTy.beq, IntWidth.beq,
          beq_self_eq_true, Bool.true_and, Bool.not_true, hhi, Trusted.MirSemantics.getElem?, setElem?])
      -- BB4: 10: L17 := bitAnd (move L18) 63
      let hi63 : BitVec 8 := BitVec.ofNat 8 (hi.toNat % 64)
      have hhi63_toNat : hi63.toNat = hi.toNat % 64 :=
        Nat.mod_eq_of_lt (Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide))
      let shi63 : LocalSlot := .immediate (some (Spec.u8Val hi63))
      have hcv_hi63 := u8_checkVal hi63
      have hand63 : evalBinOp .bitAnd (Spec.u8Val hi) (.scalar ⟨.i8, false, BitVec.ofNat 128 63⟩) =
          .ok (Spec.u8Val hi63) := by
        unfold Spec.u8Val
        rw [evalBinOp_bitAnd_eq .i8 false (BitVec.ofNat 128 hi.toNat) (BitVec.ofNat 128 63)
          (u8_lt_mod hi) (by decide)]
        rw [ofNat128_toNat_u8 hi]
        have h63 : (BitVec.ofNat 128 63).toNat = 63 := by decide
        rw [h63, hi_and_63_eq hi, ← hhi63_toNat, u8_trunc hi63]
      apply exec_step (s' := S28 4 11 u shi slo spos sj d d d d d d d d d u u u shi63 u d d d d d d d d) (by
        unfold evalStep
        dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
          activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
          evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy,
          shi, shi63, u, d]
        simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
          Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
        simp only [const_i8_63, Bool.not_true, Bool.false_eq_true, ite_false]; rw [hand63]
        dsimp only [writePlace, List.append]
        simp only [hcv_hi63, Bool.not_true, Bool.false_eq_true, ite_false,
          Trusted.MirSemantics.getElem?, setElem?])
      -- BB4: 11: dead 18
      apply exec_step (s' := S28 4 12 u shi slo spos sj d d d d d d d d d u u u shi63 d d d d d d d d d) (by rfl)
      -- BB4: 12: L16 := cast i16 false (move L17)
      let hi16 : BitVec 16 := BitVec.ofNat 16 (hi.toNat % 64)
      have hhi16_toNat : hi16.toNat = hi.toNat % 64 :=
        Nat.mod_eq_of_lt (Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide))
      let shi16 : LocalSlot := .immediate (some (Spec.u16Val hi16))
      have hcv_hi16 := u16_checkVal hi16
      have hcast_hi : evalIntToIntCast (Spec.u8Val hi63) (.int .i16 false) =
          .ok (Spec.u16Val hi16) := by
        unfold Spec.u8Val Spec.u16Val
        rw [evalIntToIntCast_unsigned .i8 .i16 false (BitVec.ofNat 128 hi63.toNat)]
        dsimp only [intWidthModulus]
        rw [ofNat128_toNat_u8 hi63]
        change Except.ok (Val.scalar ⟨.i16, false, BitVec.ofNat 128 ((hi63.toNat % 2 ^ 8) % 2 ^ 16)⟩) = _
        rw [Nat.mod_eq_of_lt hi63.isLt, hhi63_toNat, ← hhi16_toNat, Nat.mod_eq_of_lt hi16.isLt]
      apply exec_step (s' := S28 4 13 u shi slo spos sj d d d d d d d d d u u shi16 u d d d d d d d d d) (by
        unfold evalStep
        dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
          activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
          evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy, isIntLikeTy,
          shi63, shi16, u, d]
        simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
          Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
        rw [hcast_hi]
        dsimp only [writePlace, List.append]
        simp [hcv_hi16, Trusted.MirSemantics.getElem?, setElem?])
      -- BB4: 13: dead 17
      apply exec_step (s' := S28 4 14 u shi slo spos sj d d d d d d d d d u u shi16 d d d d d d d d d d) (by rfl)
      -- BB4: 14: L15 := shl (move L16) 8 (i32 true)
      let hiShl : BitVec 16 := BitVec.ofNat 16 (Nat.shiftLeft (hi.toNat % 64) 8)
      have hhiShl_lt : Nat.shiftLeft (hi.toNat % 64) 8 < 65536 := by
        change (hi.toNat % 64) <<< 8 < 65536; rw [Nat.shiftLeft_eq]; have := Nat.mod_lt hi.toNat (show 0 < 64 by decide); omega
      have hhiShl_toNat : hiShl.toNat = Nat.shiftLeft (hi.toNat % 64) 8 := Nat.mod_eq_of_lt hhiShl_lt
      let shiShl : LocalSlot := .immediate (some (Spec.u16Val hiShl))
      have hcv_hiShl := u16_checkVal hiShl
      have hshl8 : evalBinOp .shl (Spec.u16Val hi16) (.scalar ⟨.i32, true, BitVec.ofNat 128 8⟩) =
          .ok (Spec.u16Val hiShl) := by
        unfold Spec.u16Val
        rw [evalBinOp_shl_unsigned_signed_rhs_eq .i16 .i32 (u16_lt_mod hi16) (by decide)]
        rw [ofNat128_toNat_u16 hi16, hhi16_toNat]
        have h8 : Nat.mod (BitVec.ofNat 128 8).toNat IntWidth.i16.bitWidth = 8 := by decide
        rw [h8]
        dsimp only [intWidthModulus]
        change Except.ok (Val.scalar ⟨.i16, false, BitVec.ofNat 128 ((Nat.shiftLeft (hi.toNat % 64) 8) % 65536)⟩) = _
        rw [Nat.mod_eq_of_lt hhiShl_lt, ← hhiShl_toNat]
      apply exec_step (s' := S28 4 15 u shi slo spos sj d d d d d d d d d u shiShl u d d d d d d d d d d) (by
        unfold evalStep
        dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
          activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
          evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy,
          shi16, shiShl, u, d]
        simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
          Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
        simp only [const_i32s_8, Bool.not_true, Bool.false_eq_true, ite_false]; rw [hshl8]
        dsimp only [writePlace, List.append]
        simp only [hcv_hiShl, Bool.not_true, Bool.false_eq_true, ite_false,
          Trusted.MirSemantics.getElem?, setElem?])
      -- BB4: 15..17: dead 16, live 19, live 20
      apply exec_step (s' := S28 4 16 u shi slo spos sj d d d d d d d d d u shiShl d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 4 17 u shi slo spos sj d d d d d d d d d u shiShl d d d u d d d d d d d) (by rfl)
      apply exec_step (s' := S28 4 18 u shi slo spos sj d d d d d d d d d u shiShl d d d u u d d d d d d) (by rfl)
      -- BB4: 18: L20 := copy L2
      apply exec_step (s' := S28 4 19 u shi slo spos sj d d d d d d d d d u shiShl d d d u slo d d d d d d) (by
        unfold evalStep
        dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
          activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
          evalRvalue, evalOperandToSlot, writePlace, slo, shiShl, u, d]
        simp only [List.isEmpty, Bool.false_eq_true, ite_false, MirTy.beq, IntWidth.beq,
          beq_self_eq_true, Bool.true_and, Bool.not_true, hlo, Trusted.MirSemantics.getElem?, setElem?])
      -- BB4: 19: L19 := cast i16 false (move L20)
      let lo16 : BitVec 16 := BitVec.ofNat 16 lo.toNat
      have hlo16_toNat : lo16.toNat = lo.toNat :=
        Nat.mod_eq_of_lt (Nat.lt_trans lo.isLt (by decide))
      let slo16 : LocalSlot := .immediate (some (Spec.u16Val lo16))
      have hcv_lo16 := u16_checkVal lo16
      have hcast_lo : evalIntToIntCast (Spec.u8Val lo) (.int .i16 false) =
          .ok (Spec.u16Val lo16) := by
        unfold Spec.u8Val Spec.u16Val
        rw [evalIntToIntCast_unsigned .i8 .i16 false (BitVec.ofNat 128 lo.toNat)]
        dsimp only [intWidthModulus]
        rw [ofNat128_toNat_u8 lo]
        change Except.ok (Val.scalar ⟨.i16, false, BitVec.ofNat 128 ((lo.toNat % 2 ^ 8) % 2 ^ 16)⟩) = _
        rw [Nat.mod_eq_of_lt lo.isLt, ← hlo16_toNat, Nat.mod_eq_of_lt lo16.isLt]
      apply exec_step (s' := S28 4 20 u shi slo spos sj d d d d d d d d d u shiShl d d d slo16 u d d d d d d) (by
        unfold evalStep
        dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
          activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
          evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy, isIntLikeTy,
          slo, slo16, shiShl, u, d]
        simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
          Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
        rw [hcast_lo]
        dsimp only [writePlace, List.append]
        simp [hcv_lo16, Trusted.MirSemantics.getElem?, setElem?])
      -- BB4: 20: dead 20
      apply exec_step (s' := S28 4 21 u shi slo spos sj d d d d d d d d d u shiShl d d d slo16 d d d d d d d) (by rfl)
      -- BB4: 21: L14 := bitOr (move L15) (move L19)
      let ptrNat : Nat := (hi.toNat % 64) * 256 + lo.toNat
      have hptr_lt : ptrNat < 65536 := by
        have := Nat.mod_lt hi.toNat (show 0 < 64 by decide); have := lo.isLt; omega
      let ptr16 : BitVec 16 := BitVec.ofNat 16 ptrNat
      have hptr16_toNat : ptr16.toNat = ptrNat := Nat.mod_eq_of_lt hptr_lt
      let sptr : LocalSlot := .immediate (some (Spec.u16Val ptr16))
      have hcv_ptr := u16_checkVal ptr16
      have hor_ptr : evalBinOp .bitOr (Spec.u16Val hiShl) (Spec.u16Val lo16) =
          .ok (Spec.u16Val ptr16) := by
        unfold Spec.u16Val
        rw [evalBinOp_bitOr_eq .i16 false (BitVec.ofNat 128 hiShl.toNat) (BitVec.ofNat 128 lo16.toNat)
          (u16_lt_mod hiShl) (u16_lt_mod lo16)]
        rw [ofNat128_toNat_u16 hiShl, ofNat128_toNat_u16 lo16, hhiShl_toNat, hlo16_toNat,
          ptr_or_eq hi lo]
        change Except.ok (Val.scalar ⟨.i16, false, truncateBits .i16 (BitVec.ofNat 128 ptrNat)⟩) = _
        rw [← hptr16_toNat, u16_trunc ptr16]
      apply exec_step (s' := S28 4 22 u shi slo spos sj d d d d d d d d d sptr u d d d u d d d d d d d) (by
        unfold evalStep
        dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
          activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
          evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy,
          shiShl, slo16, sptr, u, d]
        simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
          Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
        rw [hor_ptr]
        dsimp only [writePlace, List.append]
        simp only [hcv_ptr, Bool.not_true, Bool.false_eq_true, ite_false,
          Trusted.MirSemantics.getElem?, setElem?])
      -- BB4: 22..26: dead 19, dead 15, live 21, live 22, live 23
      apply exec_step (s' := S28 4 23 u shi slo spos sj d d d d d d d d d sptr u d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 4 24 u shi slo spos sj d d d d d d d d d sptr d d d d d d d d d d d d) (by rfl)
      apply exec_step (s' := S28 4 25 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit d d d d d) (by rfl)
      apply exec_step (s' := S28 4 26 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d d d d) (by rfl)
      apply exec_step (s' := S28 4 27 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u u d d d) (by rfl)
      -- BB4: 27: L23 := copy L14
      apply exec_step (s' := S28 4 28 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u sptr d d d) (by
        unfold evalStep
        dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
          activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
          evalRvalue, evalOperandToSlot, writePlace, sptr, u, d]
        simp only [List.isEmpty, Bool.false_eq_true, ite_false, MirTy.beq, IntWidth.beq,
          beq_self_eq_true, Bool.true_and, Bool.not_true, hcv_ptr, Trusted.MirSemantics.getElem?, setElem?])
      -- BB4: 28: L22 := lt (move L23) 12
      let bHdr : Bool := decide (ptrNat < 12)
      have hlt12 : evalBinOp .lt (Spec.u16Val ptr16) (.scalar ⟨.i16, false, BitVec.ofNat 128 12⟩) =
          .ok (.bool bHdr) := by
        unfold Spec.u16Val
        rw [(evalBinOp_cmp_eq .i16 false (BitVec.ofNat 128 ptr16.toNat) (BitVec.ofNat 128 12)).2.2.1]
        rw [u16_decode ptr16, hptr16_toNat]
        have hd12 : decodeScalar ⟨.i16, false, BitVec.ofNat 128 12⟩ = Int.ofNat 12 := by decide
        rw [hd12, decide_int_lt]
      let sbHdr : LocalSlot := .immediate (some (.bool bHdr))
      apply exec_step (s' := S28 4 29 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit sbHdr u d d d) (by
        unfold evalStep
        dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
          activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
          evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy,
          sptr, sbHdr, u, d]
        simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
          Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
        simp only [const_i16_12, Bool.not_true, Bool.false_eq_true, ite_false]; rw [hlt12]
        dsimp only [writePlace, checkVal, Val.ty?, MirTy.beq, List.append]
        simp only [Bool.not_true, Bool.false_eq_true, ite_false,
          Trusted.MirSemantics.getElem?, setElem?])
      cases hbHdr : bHdr with
      | true =>
        have hLt12 : ptrNat < 12 := of_decide_eq_true hbHdr
        have hSpec0 : Spec.expectedReturn hi lo pos jumps = .returned ⟨Spec.u16Val 0#16, ⟨[]⟩⟩ := by
          unfold Spec.expectedReturn Spec.expectedTargetNat
          have hf : ¬ (192 ≤ hi.toNat ∧ jumps.toNat < 16 ∧
              12 ≤ hi.toNat % 64 * 256 + lo.toNat ∧ hi.toNat % 64 * 256 + lo.toNat < pos.toNat) := by
            dsimp only [ptrNat] at hLt12; omega
          simp [hf]
        rw [hSpec0]
        -- switchInt true -> BB5 -> BB9 -> BB10
        apply exec_step (s' := S28 5 0 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u u d d d) (by
          unfold evalStep
          dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
            activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalTerminator,
            evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy, sbHdr, sptr, u, d]
          rw [hbHdr]; rfl)
        apply exec_step (s' := S28 5 1 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d d d d) (by rfl)
        apply exec_step (s' := S28 9 0 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d d d d) (by rfl)
        apply exec_step (s' := S28 9 1 s0 shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d d d d) (by rfl)
        apply exec_step (s' := S28 9 2 s0 shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d d d d) (by rfl)
        apply exec_step (s' := S28 9 3 s0 shi slo spos sj d d d d d d d d d sptr d d d d d d sunit d d d d d) (by rfl)
        apply exec_step (s' := S28 9 4 s0 shi slo spos sj d d d d d d d d d sptr d d d d d d d d d d d d) (by rfl)
        apply exec_step (s' := S28 9 5 s0 shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) (by rfl)
        apply exec_step (s' := S28 10 0 s0 shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) (by rfl)
        exact exec_mono (by decide) (exec_bb10 0#16 _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _)
      | false =>
        have hGe12 : 12 ≤ ptrNat := Nat.le_of_not_lt (of_decide_eq_false hbHdr)
        -- switchInt false -> BB6
        apply exec_step (s' := S28 6 0 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u u d d d) (by
          unfold evalStep
          dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
            activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalTerminator,
            evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy, sbHdr, sptr, u, d]
          rw [hbHdr]; rfl)
        -- BB6: dead 23, live 24, live 25, L25 := copy L14, live 26, L26 := copy L3, L24 := ge (move L25) (move L26)
        apply exec_step (s' := S28 6 1 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d d d d) (by rfl)
        apply exec_step (s' := S28 6 2 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u d d) (by rfl)
        apply exec_step (s' := S28 6 3 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u u d) (by rfl)
        apply exec_step (s' := S28 6 4 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u sptr d) (by
          unfold evalStep
          dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
            activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
            evalRvalue, evalOperandToSlot, writePlace, sptr, u, d]
          simp only [List.isEmpty, Bool.false_eq_true, ite_false, MirTy.beq, IntWidth.beq,
            beq_self_eq_true, Bool.true_and, Bool.not_true, hcv_ptr, Trusted.MirSemantics.getElem?, setElem?])
        apply exec_step (s' := S28 6 5 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u sptr u) (by rfl)
        apply exec_step (s' := S28 6 6 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u sptr spos) (by
          unfold evalStep
          dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
            activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
            evalRvalue, evalOperandToSlot, writePlace, spos, sptr, u, d]
          simp only [List.isEmpty, Bool.false_eq_true, ite_false, MirTy.beq, IntWidth.beq,
            beq_self_eq_true, Bool.true_and, Bool.not_true, hpos, Trusted.MirSemantics.getElem?, setElem?])
        let bFwd : Bool := decide (ptrNat ≥ pos.toNat)
        have hgePos : evalBinOp .ge (Spec.u16Val ptr16) (Spec.u16Val pos) = .ok (.bool bFwd) := by
          unfold Spec.u16Val
          rw [(evalBinOp_cmp_eq .i16 false (BitVec.ofNat 128 ptr16.toNat) (BitVec.ofNat 128 pos.toNat)).2.2.2.2.2]
          rw [u16_decode ptr16, u16_decode pos, hptr16_toNat, decide_int_ge]
        let sbFwd : LocalSlot := .immediate (some (.bool bFwd))
        apply exec_step (s' := S28 6 7 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d sbFwd u u) (by
          unfold evalStep
          dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
            activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
            evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy,
            sptr, spos, sbFwd, u, d]
          simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
            Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
          rw [hgePos]
          dsimp only [writePlace, checkVal, Val.ty?, MirTy.beq, List.append]
          simp only [Bool.not_true, Bool.false_eq_true, ite_false,
            Trusted.MirSemantics.getElem?, setElem?])
        cases hbFwd : bFwd with
        | true =>
          have hGePos : pos.toNat ≤ ptrNat := of_decide_eq_true hbFwd
          have hSpec0 : Spec.expectedReturn hi lo pos jumps = .returned ⟨Spec.u16Val 0#16, ⟨[]⟩⟩ := by
            unfold Spec.expectedReturn Spec.expectedTargetNat
            have hf : ¬ (192 ≤ hi.toNat ∧ jumps.toNat < 16 ∧
                12 ≤ hi.toNat % 64 * 256 + lo.toNat ∧ hi.toNat % 64 * 256 + lo.toNat < pos.toNat) := by
              dsimp only [ptrNat] at hGePos; omega
            simp [hf]
          rw [hSpec0]
          -- switchInt true -> BB7 -> BB9 -> BB10
          apply exec_step (s' := S28 7 0 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u u u) (by
            unfold evalStep
            dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
              activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalTerminator,
              evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy, sbFwd, sptr, u, d]
            rw [hbFwd]; rfl)
          apply exec_step (s' := S28 7 1 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u u d) (by rfl)
          apply exec_step (s' := S28 7 2 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u d d) (by rfl)
          apply exec_step (s' := S28 9 0 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u d d) (by rfl)
          apply exec_step (s' := S28 9 1 s0 shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u d d) (by rfl)
          apply exec_step (s' := S28 9 2 s0 shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d d d d) (by rfl)
          apply exec_step (s' := S28 9 3 s0 shi slo spos sj d d d d d d d d d sptr d d d d d d sunit d d d d d) (by rfl)
          apply exec_step (s' := S28 9 4 s0 shi slo spos sj d d d d d d d d d sptr d d d d d d d d d d d d) (by rfl)
          apply exec_step (s' := S28 9 5 s0 shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) (by rfl)
          apply exec_step (s' := S28 10 0 s0 shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) (by rfl)
          exact exec_mono (by decide) (exec_bb10 0#16 _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _)
        | false =>
          have hLtPos : ptrNat < pos.toNat := Nat.lt_of_not_ge (of_decide_eq_false hbFwd)
          have hSpecOk : Spec.expectedReturn hi lo pos jumps = .returned ⟨Spec.u16Val ptr16, ⟨[]⟩⟩ := by
            unfold Spec.expectedReturn Spec.expectedTargetNat
            have ht : 192 ≤ hi.toNat ∧ jumps.toNat < 16 ∧
                12 ≤ hi.toNat % 64 * 256 + lo.toNat ∧ hi.toNat % 64 * 256 + lo.toNat < pos.toNat :=
              ⟨hTag, hLt16, hGe12, hLtPos⟩
            simp [ht, ptr16, ptrNat]
          rw [hSpecOk]
          -- switchInt false -> BB8 -> BB10
          apply exec_step (s' := S28 8 0 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u u u) (by
            unfold evalStep
            dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
              activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalTerminator,
              evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy, sbFwd, sptr, u, d]
            rw [hbFwd]; rfl)
          apply exec_step (s' := S28 8 1 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u u d) (by rfl)
          apply exec_step (s' := S28 8 2 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u d d) (by rfl)
          apply exec_step (s' := S28 8 3 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d u d d) (by rfl)
          apply exec_step (s' := S28 8 4 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit u d d d d) (by rfl)
          apply exec_step (s' := S28 8 5 u shi slo spos sj d d d d d d d d d sptr d d d d d d sunit d d d d d) (by rfl)
          apply exec_step (s' := S28 8 6 u shi slo spos sj d d d d d d d d d sptr d d d d d d d d d d d d) (by rfl)
          apply exec_step (s' := S28 8 7 sptr shi slo spos sj d d d d d d d d d sptr d d d d d d d d d d d d) (by
            unfold evalStep
            dsimp only [S28, mkState, List.append, entryProgForBody, Captured.program, Captured.body_0,
              activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
              evalRvalue, evalOperandToSlot, writePlace, sptr, u, d]
            simp only [List.isEmpty, Bool.false_eq_true, ite_false, MirTy.beq, IntWidth.beq,
              beq_self_eq_true, Bool.true_and, Bool.not_true, hcv_ptr, Trusted.MirSemantics.getElem?, setElem?])
          apply exec_step (s' := S28 8 8 sptr shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) (by rfl)
          apply exec_step (s' := S28 10 0 sptr shi slo spos sj d d d d d d d d d d d d d d d d d d d d d d) (by rfl)
          exact exec_mono (by decide) (exec_bb10 ptr16 _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _ _)

private theorem totalCorrectness : Spec.compressionTargetCorrect Captured.program := by
  intro hi lo pos jumps
  have ⟨post, terminates, out, returned, result⟩ :=
    wellFormed_and_spec_of_wp (entryProgForBody Captured.program 0)
      { args := [Spec.u8Val hi, Spec.u8Val lo, Spec.u16Val pos, Spec.u8Val jumps] } 80
      (fun outcome => outcome = Spec.expectedReturn hi lo pos jumps)
      (wpProg_of_execProg (execution hi lo pos jumps))
  exact ⟨post, terminates, result ▸ returned⟩

private theorem scalar_i8_of_checkVal (v : Val)
    (h : checkVal v (MirTy.int IntWidth.i8 false) = true) :
    ∃ x : BitVec 8, v = Spec.u8Val x := by
  obtain ⟨bits, rfl, htrunc⟩ := checkVal_int_iff.mp h
  have hToNat : bits.toNat = Nat.mod bits.toNat (intWidthModulus .i8) := by
    rw [← toNat_truncateBits .i8 bits, htrunc]
  have hlt : bits.toNat < 2 ^ 8 := by rw [hToNat]; exact Nat.mod_lt _ (by decide)
  refine ⟨BitVec.ofNat 8 bits.toNat, ?_⟩
  unfold Spec.u8Val; congr 1; congr 1
  apply bitVec_eq_of_toNat_eq
  have h8 : (BitVec.ofNat 8 bits.toNat).toNat = bits.toNat := Nat.mod_eq_of_lt hlt
  rw [h8]
  exact (Nat.mod_eq_of_lt (Nat.lt_trans hlt (by decide))).symm

private theorem scalar_i16_of_checkVal (v : Val)
    (h : checkVal v (MirTy.int IntWidth.i16 false) = true) :
    ∃ x : BitVec 16, v = Spec.u16Val x := by
  obtain ⟨bits, rfl, htrunc⟩ := checkVal_int_iff.mp h
  have hToNat : bits.toNat = Nat.mod bits.toNat (intWidthModulus .i16) := by
    rw [← toNat_truncateBits .i16 bits, htrunc]
  have hlt : bits.toNat < 2 ^ 16 := by rw [hToNat]; exact Nat.mod_lt _ (by decide)
  refine ⟨BitVec.ofNat 16 bits.toNat, ?_⟩
  unfold Spec.u16Val; congr 1; congr 1
  apply bitVec_eq_of_toNat_eq
  have h16 : (BitVec.ofNat 16 bits.toNat).toNat = bits.toNat := Nat.mod_eq_of_lt hlt
  rw [h16]
  exact (Nat.mod_eq_of_lt (Nat.lt_trans hlt (by decide))).symm

public theorem verify : Expected.claim := by
  refine ⟨rfl, rfl, rfl, rfl, rfl, rfl, ?_, totalCorrectness⟩
  intro id body found
  cases id with
  | zero =>
    have same : Captured.program.bodies[0] = body := Option.some.inj found
    subst body
    refine ⟨found, rfl, ?_⟩
    intro args valid _
    cases args with
    | nil => cases valid
    | cons v0 r1 =>
      cases r1 with
      | nil =>
        change (checkVal v0 (.int .i8 false) && false) = true at valid
        cases hv0 : checkVal v0 (.int .i8 false) <;> (rw [hv0] at valid; cases valid)
      | cons v1 r2 =>
        cases r2 with
        | nil =>
          change (checkVal v0 (.int .i8 false) && (checkVal v1 (.int .i8 false) && false)) = true at valid
          cases hv0 : checkVal v0 (.int .i8 false) <;> cases hv1 : checkVal v1 (.int .i8 false) <;>
            (rw [hv0, hv1] at valid; cases valid)
        | cons v2 r3 =>
          cases r3 with
          | nil =>
            change (checkVal v0 (.int .i8 false) && (checkVal v1 (.int .i8 false) &&
              (checkVal v2 (.int .i16 false) && false))) = true at valid
            cases hv0 : checkVal v0 (.int .i8 false) <;> cases hv1 : checkVal v1 (.int .i8 false) <;>
              cases hv2 : checkVal v2 (.int .i16 false) <;> (rw [hv0, hv1, hv2] at valid; cases valid)
          | cons v3 r4 =>
            cases r4 with
            | nil =>
              change (checkVal v0 (.int .i8 false) &&
                (checkVal v1 (.int .i8 false) &&
                (checkVal v2 (.int .i16 false) &&
                (checkVal v3 (.int .i8 false) && true)))) = true at valid
              cases hv0 : checkVal v0 (.int .i8 false) with
              | false => rw [hv0] at valid; cases valid
              | true =>
                cases hv1 : checkVal v1 (.int .i8 false) with
                | false => rw [hv0, hv1] at valid; cases valid
                | true =>
                  cases hv2 : checkVal v2 (.int .i16 false) with
                  | false => rw [hv0, hv1, hv2] at valid; cases valid
                  | true =>
                    cases hv3 : checkVal v3 (.int .i8 false) with
                    | false => rw [hv0, hv1, hv2, hv3] at valid; cases valid
                    | true =>
                      obtain ⟨hi, rfl⟩ := scalar_i8_of_checkVal v0 hv0
                      obtain ⟨lo, rfl⟩ := scalar_i8_of_checkVal v1 hv1
                      obtain ⟨pos, rfl⟩ := scalar_i16_of_checkVal v2 hv2
                      obtain ⟨jumps, rfl⟩ := scalar_i8_of_checkVal v3 hv3
                      exact (totalCorrectness hi lo pos jumps).1.1
            | cons _ _ =>
              change (checkVal v0 (.int .i8 false) &&
                (checkVal v1 (.int .i8 false) &&
                (checkVal v2 (.int .i16 false) &&
                (checkVal v3 (.int .i8 false) && false)))) = true at valid
              cases hv0 : checkVal v0 (.int .i8 false) <;>
                cases hv1 : checkVal v1 (.int .i8 false) <;>
                cases hv2 : checkVal v2 (.int .i16 false) <;>
                cases hv3 : checkVal v3 (.int .i8 false) <;>
                (rw [hv0, hv1, hv2, hv3] at valid; cases valid)
  | succ id => cases found

end Proof
