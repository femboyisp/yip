module
prelude
import Init.Data.BitVec.Lemmas
import Init.Data.Nat.Lemmas
public import Expected
import Anneal.MirWp
import Anneal.MirWp.Scalars
import Anneal.MirWp.Reflection

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp Anneal.Framework.StepWp

private theorem ofNat128_toNat_u8 (x : BitVec 8) :
    (BitVec.ofNat 128 x.toNat).toNat = x.toNat := by
  have hx : x.toNat < Nat.pow 2 128 := Nat.lt_trans x.isLt (by decide)
  exact Nat.mod_eq_of_lt hx

private theorem u8_lt_mod (x : BitVec 8) :
    (BitVec.ofNat 128 x.toNat).toNat < intWidthModulus .i8 := by
  rw [ofNat128_toNat_u8]
  exact x.isLt

private theorem u8_trunc (x : BitVec 8) :
    truncateBits .i8 (BitVec.ofNat 128 x.toNat) = BitVec.ofNat 128 x.toNat :=
  truncateBits_of_toNat_lt (u8_lt_mod x)

private theorem u8_checkVal (x : BitVec 8) :
    checkVal (Spec.u8Val x) (.int .i8 false) = true :=
  checkVal_int_iff.mpr ⟨BitVec.ofNat 128 x.toNat, rfl, u8_trunc x⟩

private theorem u8_xor_nat (a b : BitVec 8) :
    truncateBits .i8 (BitVec.ofNat 128 (Nat.xor (BitVec.ofNat 128 a.toNat).toNat (BitVec.ofNat 128 b.toNat).toNat)) =
      BitVec.ofNat 128 (BitVec.xor a b).toNat := by
  rw [ofNat128_toNat_u8 a, ofNat128_toNat_u8 b]
  have hab : (BitVec.xor a b).toNat = Nat.xor a.toNat b.toNat := BitVec.toNat_xor a b
  rw [← hab]
  exact u8_trunc (BitVec.xor a b)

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

private noncomputable abbrev mkS (stmtIdx : Nat) (l0 l1 l2 l3 l4 : LocalSlot) : State :=
  mkState 0 stmtIdx [l0, l1, l2, l3, l4] 0

private theorem execution (a b : BitVec 8) :
    execProg (entryProgForBody Captured.program 0) 9
      { args := [Spec.u8Val a, Spec.u8Val b] }
      (fun outcome => outcome = Spec.expectedReturn a b) := by
  have hValidArgs : ValidEntryArgs Captured.body_0 [Spec.u8Val a, Spec.u8Val b] := by
    change (checkVal (Spec.u8Val a) (.int .i8 false) &&
      (checkVal (Spec.u8Val b) (.int .i8 false) && true)) = true
    rw [u8_checkVal a, u8_checkVal b]
    rfl
  have hInit := initState_eq_ok
    (p := entryProgForBody Captured.program 0)
    (body := Captured.body_0)
    (args := [Spec.u8Val a, Spec.u8Val b])
    rfl rfl hValidArgs
  have ha := u8_checkVal a
  have hb := u8_checkVal b
  have hxor := evalBinOp_bitXor_eq .i8 false (BitVec.ofNat 128 a.toNat) (BitVec.ofNat 128 b.toNat)
    (u8_lt_mod a) (u8_lt_mod b)
  rw [u8_xor_nat] at hxor
  have hcv := u8_checkVal (BitVec.xor a b)
  let u : LocalSlot := .immediate none
  let sa : LocalSlot := .immediate (some (Spec.u8Val a))
  let sb : LocalSlot := .immediate (some (Spec.u8Val b))
  let sres : LocalSlot := .immediate (some (Spec.u8Val (BitVec.xor a b)))
  unfold execProg
  rw [hInit]
  dsimp only
  change execState (entryProgForBody Captured.program 0) 9 (mkS 0 u sa sb .dead .dead) _
  -- Step 1: storageLive 3
  apply exec_step (s' := mkS 1 u sa sb u .dead) (by rfl)
  -- Step 2: assign 3 := copy 1
  apply exec_step (s' := mkS 2 u sa sb sa .dead) (by
    unfold evalStep
    dsimp only [mkS, mkState, entryProgForBody, Captured.program, Captured.body_0,
      activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
      evalRvalue, evalOperandToSlot, writePlace, sa, u]
    simp only [List.isEmpty, Bool.false_eq_true, ite_false, MirTy.beq, IntWidth.beq,
      beq_self_eq_true, Bool.true_and, Bool.not_true, ha, Trusted.MirSemantics.getElem?, setElem?])
  -- Step 3: storageLive 4
  apply exec_step (s' := mkS 3 u sa sb sa u) (by rfl)
  -- Step 4: assign 4 := copy 2
  apply exec_step (s' := mkS 4 u sa sb sa sb) (by
    unfold evalStep
    dsimp only [mkS, mkState, entryProgForBody, Captured.program, Captured.body_0,
      activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
      evalRvalue, evalOperandToSlot, writePlace, sb, u]
    simp only [List.isEmpty, Bool.false_eq_true, ite_false, MirTy.beq, IntWidth.beq,
      beq_self_eq_true, Bool.true_and, Bool.not_true, hb, Trusted.MirSemantics.getElem?, setElem?])
  -- Step 5: assign 0 := bitXor (move 3) (move 4)
  apply exec_step (s' := mkS 5 sres sa sb u u) (by
    unfold evalStep
    dsimp only [mkS, mkState, entryProgForBody, Captured.program, Captured.body_0,
      activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalStatement,
      evalRvalue, evalPrimitiveOperand, evalOperandToSlot, isPrimitiveReadableTy,
      sa, sb, sres, u, Spec.u8Val]
    simp only [List.isEmpty, Bool.false_eq_true, ite_false, Bool.not_true,
      Trusted.MirSemantics.getElem?, setElem?, liveUninitSlot]
    rw [hxor]
    dsimp only [writePlace]
    unfold Spec.u8Val at hcv
    simp only [hcv, Bool.not_true, Bool.false_eq_true, ite_false,
      Trusted.MirSemantics.getElem?, setElem?])
  -- Step 6: storageDead 4
  apply exec_step (s' := mkS 6 sres sa sb u .dead) (by rfl)
  -- Step 7: storageDead 3
  apply exec_step (s' := mkS 7 sres sa sb .dead .dead) (by rfl)
  -- Step 8: return_
  apply exec_done (out := Spec.expectedReturn a b) (by
    unfold evalStep
    dsimp only [mkS, mkState, entryProgForBody, Captured.program, Captured.body_0,
      activeFrameBody, Trusted.MirSemantics.getElem?, attachCallers, evalTerminator,
      sres, Spec.expectedReturn]
    simp only [List.length, Nat.beq, ite_true]
    rfl)
  rfl

private theorem totalCorrectness : Spec.gf256AddCorrect Captured.program := by
  intro a b
  have ⟨post, terminates, out, returned, result⟩ :=
    wellFormed_and_spec_of_wp (entryProgForBody Captured.program 0)
      { args := [Spec.u8Val a, Spec.u8Val b] } 9
      (fun outcome => outcome = Spec.expectedReturn a b)
      (wpProg_of_execProg (execution a b))
  exact ⟨post, terminates, result ▸ returned⟩

private theorem scalar_i8_of_checkVal (v : Val)
    (h : checkVal v (MirTy.int IntWidth.i8 false) = true) :
    ∃ x : BitVec 8, v = Spec.u8Val x := by
  obtain ⟨bits, rfl, htrunc⟩ := checkVal_int_iff.mp h
  have hToNat : bits.toNat = Nat.mod bits.toNat (intWidthModulus .i8) := by
    rw [← toNat_truncateBits .i8 bits, htrunc]
  have hlt : bits.toNat < 256 := by
    rw [hToNat]
    exact Nat.mod_lt _ (by decide)
  refine ⟨BitVec.ofNat 8 bits.toNat, ?_⟩
  unfold Spec.u8Val
  congr 1
  congr 1
  apply bitVec_eq_of_toNat_eq
  have h8 : (BitVec.ofNat 8 bits.toNat).toNat = bits.toNat := Nat.mod_eq_of_lt hlt
  rw [h8]
  exact (Nat.mod_eq_of_lt (Nat.lt_trans hlt (show 256 < Nat.pow 2 128 by decide))).symm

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
          change (checkVal v0 (.int .i8 false) && false) = true at valid
          cases hv0 : checkVal v0 (.int .i8 false) <;> (rw [hv0] at valid; cases valid)
        | cons v1 rest2 =>
          cases rest2 with
          | nil =>
            change (checkVal v0 (.int .i8 false) &&
              (checkVal v1 (.int .i8 false) && true)) = true at valid
            cases hv0 : checkVal v0 (MirTy.int IntWidth.i8 false) with
            | false => rw [hv0] at valid; cases valid
            | true =>
              cases hv1 : checkVal v1 (MirTy.int IntWidth.i8 false) with
              | false => rw [hv0, hv1] at valid; cases valid
              | true =>
                obtain ⟨a, rfl⟩ := scalar_i8_of_checkVal v0 hv0
                obtain ⟨b, rfl⟩ := scalar_i8_of_checkVal v1 hv1
                exact (totalCorrectness a b).1.1
          | cons v2 rest3 =>
            change (checkVal v0 (.int .i8 false) &&
              (checkVal v1 (.int .i8 false) && false)) = true at valid
            cases hv0 : checkVal v0 (.int .i8 false) <;> cases hv1 : checkVal v1 (.int .i8 false) <;>
              (rw [hv0, hv1] at valid; cases valid)
  | succ id => cases found

end Proof
