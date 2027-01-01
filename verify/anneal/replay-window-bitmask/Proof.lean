module
prelude
import Init.Data.BitVec.Lemmas
import Init.Data.Nat.Lemmas
import Init.Data.Nat.Bitwise.Lemmas
public import Expected
import Anneal.MirWp
import Anneal.MirWp.Scalars
import Anneal.MirWp.Reflection

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp Anneal.Framework.StepWp

private theorem ofNat128_toNat_u64 (x : BitVec 64) :
    (BitVec.ofNat 128 x.toNat).toNat = x.toNat := by
  have hx : x.toNat < Nat.pow 2 128 := Nat.lt_trans x.isLt (by decide)
  exact Nat.mod_eq_of_lt hx

private theorem u64_lt_mod (x : BitVec 64) :
    (BitVec.ofNat 128 x.toNat).toNat < intWidthModulus .i64 := by
  rw [ofNat128_toNat_u64]
  exact x.isLt

private theorem u64_trunc (x : BitVec 64) :
    truncateBits .i64 (BitVec.ofNat 128 x.toNat) = BitVec.ofNat 128 x.toNat :=
  truncateBits_of_toNat_lt (u64_lt_mod x)

private theorem u64_checkVal (x : BitVec 64) :
    checkVal (Spec.u64Val x) (.int .i64 false) = true :=
  checkVal_int_iff.mpr ⟨BitVec.ofNat 128 x.toNat, rfl, u64_trunc x⟩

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

private noncomputable abbrev mkS (stmtIdx : Nat) (l0 l1 l2 l3 : LocalSlot) : State :=
  mkState 0 stmtIdx [l0, l1, l2, l3] 0

private theorem and63_eq_mod64 (n : Nat) : Nat.land n 63 = n % 64 := by
  have h : Nat.land n (2 ^ 6 - 1) = n % 2 ^ 6 := Nat.and_two_pow_sub_one_eq_mod n 6
  exact h

private theorem u64_and63 (c : BitVec 64) :
    truncateBits .i64 (BitVec.ofNat 128 (Nat.land (BitVec.ofNat 128 c.toNat).toNat (BitVec.ofNat 128 63).toNat)) =
      BitVec.ofNat 128 (c.toNat % 64) := by
  rw [ofNat128_toNat_u64 c]
  have h63 : (BitVec.ofNat 128 63).toNat = 63 := by decide
  rw [h63, and63_eq_mod64]
  apply truncateBits_of_toNat_lt
  have h128 : (BitVec.ofNat 128 (c.toNat % 64)).toNat = c.toNat % 64 :=
    Nat.mod_eq_of_lt (Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide))
  rw [h128]
  exact Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide)

private theorem u64_shl_mask (c : BitVec 64) :
    truncateBits .i64
      (bvOfInt 128
        (intShiftLeft (decodeScalar ⟨.i64, false, BitVec.ofNat 128 1⟩)
          (intEmod (decodeScalar ⟨.i64, false, BitVec.ofNat 128 (c.toNat % 64)⟩)
            (Int.ofNat IntWidth.i64.bitWidth)).toNat)) =
      BitVec.ofNat 128 (Spec.expectedMask c).toNat := by
  have hm : (BitVec.ofNat 128 (c.toNat % 64)).toNat = c.toNat % 64 :=
    Nat.mod_eq_of_lt (Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide))
  have hmod_lt : (BitVec.ofNat 128 (c.toNat % 64)).toNat < intWidthModulus .i64 := by
    rw [hm]
    exact Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide)
  have htrunc_m : truncateBits .i64 (BitVec.ofNat 128 (c.toNat % 64)) = BitVec.ofNat 128 (c.toNat % 64) :=
    truncateBits_of_toNat_lt hmod_lt
  have htrunc_1 : (truncateBits .i64 (BitVec.ofNat 128 1)).toNat = 1 := by decide
  have hbw : (Int.ofNat (IntWidth.i64.byteSize * 8)).natAbs = 64 := by decide
  have hmod : (c.toNat % 64) % 64 = c.toNat % 64 := Nat.mod_eq_of_lt (Nat.mod_lt _ (by decide))
  have hlt64 : Nat.shiftLeft 1 (c.toNat % 64) < 2 ^ 64 := by
    change 1 <<< (c.toNat % 64) < 2 ^ 64
    rw [Nat.shiftLeft_eq, Nat.one_mul]
    exact Nat.pow_lt_pow_right (by decide) (Nat.mod_lt _ (by decide))
  have hlt128 : Nat.shiftLeft 1 (c.toNat % 64) < Nat.pow 2 128 := Nat.lt_trans hlt64 (by decide)
  have hexp : (Spec.expectedMask c).toNat = Nat.shiftLeft 1 (c.toNat % 64) := by
    unfold Spec.expectedMask
    exact Nat.mod_eq_of_lt hlt64
  unfold decodeScalar IntWidth.bitWidth intEmod intShiftLeft bvOfInt
  simp only [Bool.false_eq_true, ↓reduceIte, htrunc_1, htrunc_m, hm, hbw]
  change truncateBits .i64 (BitVec.ofNat 128 (Int.ofNat ((Nat.shiftLeft 1 (c.toNat % 64 % 64)) % (Nat.pow 2 128))).toNat) = _
  rw [hmod, Nat.mod_eq_of_lt hlt128]
  change truncateBits .i64 (BitVec.ofNat 128 (Nat.shiftLeft 1 (c.toNat % 64))) = _
  rw [← hexp]
  exact u64_trunc (Spec.expectedMask c)

private theorem execution (c : BitVec 64) :
    execProg (entryProgForBody Captured.program 0) 9
      { args := [Spec.u64Val c] }
      (fun outcome => outcome = Spec.expectedReturn c) := by
  have hValidArgs : ValidEntryArgs Captured.body_0 [Spec.u64Val c] := by
    change (checkVal (Spec.u64Val c) (.int .i64 false) && true) = true
    rw [u64_checkVal c]
    rfl
  have hInit := initState_eq_ok
    (p := entryProgForBody Captured.program 0)
    (body := Captured.body_0)
    (args := [Spec.u64Val c])
    rfl rfl hValidArgs
  have hc := u64_checkVal c
  have h63_lt : (BitVec.ofNat 128 63).toNat < intWidthModulus .i64 := by decide
  have h1_lt : (BitVec.ofNat 128 1).toNat < intWidthModulus .i64 := by decide
  have hmod_lt : (BitVec.ofNat 128 (c.toNat % 64)).toNat < intWidthModulus .i64 := by
    have hm : (BitVec.ofNat 128 (c.toNat % 64)).toNat = c.toNat % 64 :=
      Nat.mod_eq_of_lt (Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide))
    rw [hm]
    exact Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide)
  have hand := evalBinOp_bitAnd_eq .i64 false (BitVec.ofNat 128 c.toNat) (BitVec.ofNat 128 63)
    (u64_lt_mod c) h63_lt
  rw [u64_and63] at hand
  have hshl := evalBinOp_shl_eq .i64 false (BitVec.ofNat 128 1) .i64 false (BitVec.ofNat 128 (c.toNat % 64))
  rw [u64_shl_mask] at hshl
  have hcm : checkVal (.scalar ⟨.i64, false, BitVec.ofNat 128 (c.toNat % 64)⟩) (.int .i64 false) = true :=
    checkVal_int_iff.mpr ⟨BitVec.ofNat 128 (c.toNat % 64), rfl, truncateBits_of_toNat_lt hmod_lt⟩
  have hres := u64_checkVal (Spec.expectedMask c)
  let u : LocalSlot := .immediate none
  let sc : LocalSlot := .immediate (some (Spec.u64Val c))
  let sm : LocalSlot := .immediate (some (.scalar ⟨.i64, false, BitVec.ofNat 128 (c.toNat % 64)⟩))
  let sres : LocalSlot := .immediate (some (Spec.u64Val (Spec.expectedMask c)))
  unfold execProg
  rw [hInit]
  dsimp only
  change execState (entryProgForBody Captured.program 0) 9 (mkS 0 u sc .dead .dead) _
  -- Step 1: storageLive 2
  apply exec_step (s' := mkS 1 u sc u .dead) (by rfl)
  -- Step 2: storageLive 3
  apply exec_step (s' := mkS 2 u sc u u) (by rfl)
  -- Step 3: assign 3 := copy 1
  apply exec_step (s' := mkS 3 u sc u sc) (by
    unfold evalStep
    dsimp only [mkS, mkState, entryProgForBody, Captured.program, Captured.body_0,
      activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
      evalRvalue, evalOperandToSlot, writePlace, sc, u]
    simp only [List.isEmpty, Bool.false_eq_true, ite_false, MirTy.beq, IntWidth.beq,
      beq_self_eq_true, Bool.true_and, Bool.not_true, hc, Trusted.MirSemantics.getElem?, setElem?])
  have hlit63 : evalConstLit (.int .i64 false) (.scalar (BitVec.ofNat 128 63)) =
      .ok (.scalar ⟨.i64, false, BitVec.ofNat 128 63⟩) := rfl
  have hlit1 : evalConstLit (.int .i64 false) (.scalar (BitVec.ofNat 128 1)) =
      .ok (.scalar ⟨.i64, false, BitVec.ofNat 128 1⟩) := rfl
  -- Step 4: assign 2 := bitAnd (move 3) 63
  apply exec_step (s' := mkS 4 u sc sm u) (by
    unfold evalStep
    dsimp only [mkS, mkState, entryProgForBody, Captured.program, Captured.body_0,
      activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
      evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy,
      sc, sm, u, Spec.u64Val]
    rw [hlit63]
    simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
      Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
    rw [hand]
    dsimp only [writePlace]
    simp only [hcm, Bool.not_true, Bool.false_eq_true, ite_false,
      Trusted.MirSemantics.getElem?, setElem?])
  -- Step 5: storageDead 3
  apply exec_step (s' := mkS 5 u sc sm .dead) (by rfl)
  -- Step 6: assign 0 := shl 1 (move 2)
  apply exec_step (s' := mkS 6 sres sc u .dead) (by
    unfold evalStep
    dsimp only [mkS, mkState, entryProgForBody, Captured.program, Captured.body_0,
      activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
      evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy,
      sc, sm, sres, u, Spec.u64Val]
    rw [hlit1]
    simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
      Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
    rw [hshl]
    dsimp only [writePlace]
    unfold Spec.u64Val at hres
    simp only [hres, Bool.not_true, Bool.false_eq_true, ite_false,
      Trusted.MirSemantics.getElem?, setElem?])
  -- Step 7: storageDead 2
  apply exec_step (s' := mkS 7 sres sc .dead .dead) (by rfl)
  -- Step 8: return_
  apply exec_done (out := Spec.expectedReturn c) (by
    unfold evalStep
    dsimp only [mkS, mkState, entryProgForBody, Captured.program, Captured.body_0,
      activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalTerminator,
      sres, Spec.expectedReturn]
    simp only [List.length, Nat.beq, ite_true]
    rfl)
  rfl

private theorem totalCorrectness : Spec.bitMaskCorrect Captured.program := by
  intro c
  have ⟨post, terminates, out, returned, result⟩ :=
    wellFormed_and_spec_of_wp (entryProgForBody Captured.program 0)
      { args := [Spec.u64Val c] } 9
      (fun outcome => outcome = Spec.expectedReturn c)
      (wpProg_of_execProg (execution c))
  exact ⟨post, terminates, result ▸ returned⟩

private theorem scalar_i64_of_checkVal (v : Val)
    (h : checkVal v (MirTy.int IntWidth.i64 false) = true) :
    ∃ x : BitVec 64, v = Spec.u64Val x := by
  obtain ⟨bits, rfl, htrunc⟩ := checkVal_int_iff.mp h
  have hToNat : bits.toNat = Nat.mod bits.toNat (intWidthModulus .i64) := by
    rw [← toNat_truncateBits .i64 bits, htrunc]
  have hlt : bits.toNat < 2 ^ 64 := by
    rw [hToNat]
    exact Nat.mod_lt _ (by decide)
  refine ⟨BitVec.ofNat 64 bits.toNat, ?_⟩
  unfold Spec.u64Val
  congr 1
  congr 1
  apply bitVec_eq_of_toNat_eq
  have h64 : (BitVec.ofNat 64 bits.toNat).toNat = bits.toNat := Nat.mod_eq_of_lt hlt
  rw [h64]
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
      | cons v0 rest =>
        cases rest with
        | nil =>
          change (checkVal v0 (.int .i64 false) && true) = true at valid
          cases hv0 : checkVal v0 (MirTy.int IntWidth.i64 false) with
          | false => rw [hv0] at valid; cases valid
          | true =>
            obtain ⟨c, rfl⟩ := scalar_i64_of_checkVal v0 hv0
            exact (totalCorrectness c).1.1
        | cons v1 rest2 =>
          change (checkVal v0 (.int .i64 false) && false) = true at valid
          cases hv0 : checkVal v0 (.int .i64 false) <;> (rw [hv0] at valid; cases valid)
  | succ id => cases found

end Proof
