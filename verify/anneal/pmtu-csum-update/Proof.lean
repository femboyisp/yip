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
import Anneal.MirWp.MarkerCrate
import Anneal.MirSymExec

namespace Proof

open Trusted.MirAst Trusted.MirSemantics Anneal.MirWp Anneal.Framework.StepWp
open Anneal.MirTotal Anneal.MirSymExec

private noncomputable def symSum : SymScalar :=
  .binOp .add
    (.binOp .add
      (.cast .i32 false (.unOp .not (.var 0 .i16 false)))
      (.cast .i32 false (.unOp .not (.var 1 .i16 false))))
    (.cast .i32 false (.var 2 .i16 false))

private noncomputable def symF1 : SymScalar :=
  .binOp .add
    (.binOp .bitAnd symSum (.lit ⟨.i32, false, BitVec.ofNat 128 65535⟩))
    (.shift .shr symSum (.lit ⟨.i32, true, BitVec.ofNat 128 16⟩))

private noncomputable def symF2 : SymScalar :=
  .binOp .add
    (.binOp .bitAnd symF1 (.lit ⟨.i32, false, BitVec.ofNat 128 65535⟩))
    (.shift .shr symF1 (.lit ⟨.i32, true, BitVec.ofNat 128 16⟩))

private noncomputable def symRaw : SymScalar :=
  .unOp .not (.cast .i16 false symF2)

private noncomputable def symCond : SymBool :=
  .cmp .eq symRaw (.lit ⟨.i16, false, BitVec.ofNat 128 0⟩)

private noncomputable def entryArgs : List SymVal :=
  [.scalar (.var 0 .i16 false), .scalar (.var 1 .i16 false), .scalar (.var 2 .i16 false)]

private noncomputable def uSlot : SymSlot := .immediate none
private noncomputable def dSlot : SymSlot := .dead
private noncomputable def v0Slot : SymSlot := .immediate (some (.scalar (.var 0 .i16 false)))
private noncomputable def v1Slot : SymSlot := .immediate (some (.scalar (.var 1 .i16 false)))
private noncomputable def v2Slot : SymSlot := .immediate (some (.scalar (.var 2 .i16 false)))
private noncomputable def sumSlot : SymSlot := .immediate (some (.scalar symSum))
private noncomputable def f1Slot : SymSlot := .immediate (some (.scalar symF1))
private noncomputable def f2Slot : SymSlot := .immediate (some (.scalar symF2))
private noncomputable def rawSlot : SymSlot := .immediate (some (.scalar symRaw))
private noncomputable def unitSlot : SymSlot := .immediate (some (.conc .unit))
private noncomputable def condSlot : SymSlot := .immediate (some (.bool symCond))

private noncomputable def st29 : SymState :=
  { block := 0, stmt := 29, slots := [
      uSlot, v0Slot, v1Slot, v2Slot, sumSlot,
      dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot,
      dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot,
      dSlot, dSlot, dSlot, dSlot, dSlot, dSlot] }

private noncomputable def st57 : SymState :=
  { block := 0, stmt := 57, slots := [
      uSlot, v0Slot, v1Slot, v2Slot, sumSlot,
      dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot,
      f1Slot, dSlot, dSlot, dSlot, dSlot, f2Slot,
      dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot] }

private noncomputable def st70 : SymState :=
  { block := 0, stmt := 70, slots := [
      uSlot, v0Slot, v1Slot, v2Slot, sumSlot,
      dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot, dSlot,
      f1Slot, dSlot, dSlot, dSlot, dSlot, f2Slot,
      dSlot, dSlot, dSlot, dSlot, rawSlot, dSlot, dSlot, unitSlot, condSlot, uSlot] }

-- Chunked reflective symbolic execution of `update_csum_16` (4 small `rfl`s).
private theorem hChunk1 : symRunSteps Captured.body_0 29 (symEntry Captured.body_0 entryArgs) = .step st29 := rfl
private theorem hChunk2 : symRunSteps Captured.body_0 28 st29 = .step st57 := rfl
private theorem hChunk3 : symRunSteps Captured.body_0 13 st57 = .step st70 := rfl
private theorem hChunk4 :
    symRunPaths Captured.body_0 30 (.lit true) st70 =
      some [(symCond, .conc (.scalar ⟨.i16, false, BitVec.ofNat 128 65535⟩)),
            (.not symCond, .scalar symRaw)] := rfl

private theorem ofNat128_toNat_u16 (x : BitVec 16) :
    (BitVec.ofNat 128 x.toNat).toNat = x.toNat :=
  Nat.mod_eq_of_lt (Nat.lt_trans x.isLt (by decide))

private theorem u16_lt_mod (x : BitVec 16) :
    (BitVec.ofNat 128 x.toNat).toNat < intWidthModulus .i16 := by
  rw [ofNat128_toNat_u16]; exact x.isLt

private theorem u16_trunc (x : BitVec 16) :
    truncateBits .i16 (BitVec.ofNat 128 x.toNat) = BitVec.ofNat 128 x.toNat :=
  truncateBits_of_toNat_lt (u16_lt_mod x)

private theorem u16_checkVal (x : BitVec 16) :
    checkVal (Spec.u16Val x) (.int .i16 false) = true :=
  checkVal_int_iff.mpr ⟨BitVec.ofNat 128 x.toNat, rfl, u16_trunc x⟩

private theorem rfc1624_fold_eq (hc m m' : BitVec 16) :
    let sum := (65535 - hc.toNat) + (65535 - m.toNat) + m'.toNat
    let f1 := sum % 65536 + sum / 65536
    let f2 := f1 % 65536 + f1 / 65536
    let raw := 65535 - f2
    f2 < 65536 ∧
      (if raw = 0 then 65535 else raw) = Spec.expectedCsumNat hc.toNat m.toNat m'.toNat := by
  have hhc := hc.isLt
  have hm := m.isLt
  have hm' := m'.isLt
  dsimp only [Spec.expectedCsumNat]
  refine ⟨by omega, ?_⟩
  split <;> split <;> omega

private theorem evalUnOpComp_not_u16 (x : BitVec 16) :
    evalUnOpComp .not (.scalar ⟨.i16, false, BitVec.ofNat 128 x.toNat⟩) =
      .ok (.scalar ⟨.i16, false, BitVec.ofNat 128 (65535 - x.toNat)⟩) := by
  rw [evalUnOpComp_eq]
  have hN_pos : 0 < Nat.pow 2 128 := Nat.pow_pos (by decide)
  have hN_eq : Nat.pow 2 128 = 65536 * Nat.pow 2 112 := Nat.pow_add 2 16 112
  have h112_pos : 0 < Nat.pow 2 112 := Nat.pow_pos (by decide)
  have h112_ge2 : 2 ≤ Nat.pow 2 112 := by
    have h : Nat.pow 2 (1 + 111) = Nat.pow 2 1 * Nat.pow 2 111 := Nat.pow_add 2 1 111
    have hp : 0 < Nat.pow 2 111 := Nat.pow_pos (by decide)
    change 2 ≤ Nat.pow 2 (1 + 111); rw [h]; change 2 ≤ 2 * Nat.pow 2 111; omega
  have h65536_lt : 65536 < Nat.pow 2 128 := by rw [hN_eq]; omega
  have hlt : x.toNat < Nat.pow 2 128 := Nat.lt_trans x.isLt h65536_lt
  have hsub_lt : 65535 - x.toNat < 65536 := by have := x.isLt; omega
  unfold evalUnOp
  dsimp only
  have hdec : decodeScalar ⟨.i16, false, BitVec.ofNat 128 x.toNat⟩ = Int.ofNat x.toNat := by
    unfold decodeScalar; rw [u16_trunc x]; dsimp only; rw [ofNat128_toNat_u16 x]; rfl
  rw [hdec]
  have hnot : intNot (Int.ofNat x.toNat) = Int.negSucc x.toNat := rfl
  rw [hnot]
  unfold truncateScalar bvOfInt
  have hmod : intEmod (Int.negSucc x.toNat) (Int.ofNat (Nat.pow 2 128)) =
      Int.ofNat (Nat.pow 2 128 - (x.toNat + 1)) := by
    rw [intEmod_negSucc_of_pos _ _ hN_pos]
    change Int.ofNat (Nat.pow 2 128 - (x.toNat % Nat.pow 2 128 + 1)) = _
    rw [Nat.mod_eq_of_lt hlt]
  rw [hmod]
  simp only [Bool.false_eq_true, ite_false]
  dsimp only [Int.toNat]
  have hbv : truncateBits .i16 (BitVec.ofNat 128 (Nat.pow 2 128 - (x.toNat + 1))) =
      BitVec.ofNat 128 (65535 - x.toNat) := by
    apply bitVec_eq_of_toNat_eq
    rw [toNat_truncateBits]
    have h128 : (BitVec.ofNat 128 (Nat.pow 2 128 - (x.toNat + 1))).toNat = Nat.pow 2 128 - (x.toNat + 1) :=
      Nat.mod_eq_of_lt (Nat.sub_lt hN_pos (Nat.succ_pos _))
    have h128r : (BitVec.ofNat 128 (65535 - x.toNat)).toNat = 65535 - x.toNat :=
      Nat.mod_eq_of_lt (Nat.lt_trans hsub_lt h65536_lt)
    rw [h128, h128r]
    dsimp only [intWidthModulus]
    rw [show Nat.pow 2 16 = 65536 from rfl]
    have hdecomp : Nat.pow 2 128 - (x.toNat + 1) = 65536 * (Nat.pow 2 112 - 1) + (65535 - x.toNat) := by
      have hx : x.toNat + 1 ≤ 65536 := x.isLt
      have hq : Nat.pow 2 128 = 65536 * (Nat.pow 2 112 - 1) + 65536 := by
        calc Nat.pow 2 128 = 65536 * Nat.pow 2 112 := hN_eq
          _ = 65536 * ((Nat.pow 2 112 - 1) + 1) := by rw [Nat.sub_add_cancel h112_pos]
          _ = 65536 * (Nat.pow 2 112 - 1) + 65536 := by rw [Nat.mul_add, Nat.mul_one]
      rw [hq, Nat.add_sub_assoc hx, show 65536 - (x.toNat + 1) = 65535 - x.toNat by omega]
    rw [hdecomp]
    change (65536 * (Nat.pow 2 112 - 1) + (65535 - x.toNat)) % 65536 = 65535 - x.toNat
    rw [Nat.mul_add_mod, Nat.mod_eq_of_lt hsub_lt]
  rw [hbv]

private theorem evalCastComp_u16_u32 (n : Nat) (hn : n < 65536) :
    evalIntToIntCastComp (.scalar ⟨.i16, false, BitVec.ofNat 128 n⟩) (.int .i32 false) =
      .ok (.scalar ⟨.i32, false, BitVec.ofNat 128 n⟩) := by
  rw [evalIntToIntCastComp_eq]
  rw [evalIntToIntCast_unsigned .i16 .i32 false (BitVec.ofNat 128 n)]
  dsimp only [intWidthModulus]
  have h128 : (BitVec.ofNat 128 n).toNat = n := Nat.mod_eq_of_lt (Nat.lt_trans hn (by decide))
  rw [h128]
  change Except.ok (Val.scalar ⟨.i32, false, BitVec.ofNat 128 ((n % 65536) % 2 ^ 32)⟩) = _
  rw [Nat.mod_eq_of_lt hn, Nat.mod_eq_of_lt (Nat.lt_trans hn (by decide))]

private theorem evalCastComp_u32_u16 (n : Nat) (hn : n < 65536) :
    evalIntToIntCastComp (.scalar ⟨.i32, false, BitVec.ofNat 128 n⟩) (.int .i16 false) =
      .ok (.scalar ⟨.i16, false, BitVec.ofNat 128 n⟩) := by
  rw [evalIntToIntCastComp_eq]
  rw [evalIntToIntCast_unsigned .i32 .i16 false (BitVec.ofNat 128 n)]
  dsimp only [intWidthModulus]
  have h128 : (BitVec.ofNat 128 n).toNat = n := Nat.mod_eq_of_lt (Nat.lt_trans hn (by decide))
  rw [h128]
  change Except.ok (Val.scalar ⟨.i16, false, BitVec.ofNat 128 ((n % 2 ^ 32) % 65536)⟩) = _
  rw [Nat.mod_eq_of_lt (Nat.lt_trans hn (by decide)), Nat.mod_eq_of_lt hn]

private theorem evalAddComp_u32 (a b : Nat) (ha : a < 2 ^ 32) (hb : b < 2 ^ 32) (hab : a + b < 2 ^ 32) :
    evalBinOpComp .add (.scalar ⟨.i32, false, BitVec.ofNat 128 a⟩) (.scalar ⟨.i32, false, BitVec.ofNat 128 b⟩) =
      .ok (.scalar ⟨.i32, false, BitVec.ofNat 128 (a + b)⟩) := by
  rw [evalBinOpComp_eq]
  have ha128 : (BitVec.ofNat 128 a).toNat = a := Nat.mod_eq_of_lt (Nat.lt_trans ha (by decide))
  have hb128 : (BitVec.ofNat 128 b).toNat = b := Nat.mod_eq_of_lt (Nat.lt_trans hb (by decide))
  rw [evalBinOp_add_unsigned_eq .i32 (by rw [ha128]; exact ha) (by rw [hb128]; exact hb)]
  rw [ha128, hb128]
  dsimp only [intWidthModulus]
  change Except.ok (Val.scalar ⟨.i32, false, BitVec.ofNat 128 ((a + b) % 2 ^ 32)⟩) = _
  rw [Nat.mod_eq_of_lt hab]

private theorem evalAndComp_u32_65535 (a : Nat) (ha : a < 2 ^ 32) :
    evalBinOpComp .bitAnd (.scalar ⟨.i32, false, BitVec.ofNat 128 a⟩) (.scalar ⟨.i32, false, BitVec.ofNat 128 65535⟩) =
      .ok (.scalar ⟨.i32, false, BitVec.ofNat 128 (a % 65536)⟩) := by
  rw [evalBinOpComp_eq]
  have ha128 : (BitVec.ofNat 128 a).toNat = a := Nat.mod_eq_of_lt (Nat.lt_trans ha (by decide))
  have h65535 : (BitVec.ofNat 128 65535).toNat = 65535 := by decide
  have hmod : Nat.land a 65535 = a % 65536 := Nat.and_two_pow_sub_one_eq_mod a 16
  have hlt : a % 65536 < 2 ^ 32 := Nat.lt_trans (Nat.mod_lt _ (by decide)) (by decide)
  have h128 : (BitVec.ofNat 128 (a % 65536)).toNat = a % 65536 :=
    Nat.mod_eq_of_lt (Nat.lt_trans hlt (by decide))
  rw [evalBinOp_bitAnd_eq .i32 false (BitVec.ofNat 128 a) (BitVec.ofNat 128 65535)
    (by rw [ha128]; exact ha) (by decide)]
  rw [ha128, h65535, hmod]
  rw [truncateBits_of_toNat_lt (by rw [h128]; exact hlt)]

private theorem evalShrComp_u32_16 (a : Nat) (ha : a < 2 ^ 32) :
    evalBinOpComp .shr (.scalar ⟨.i32, false, BitVec.ofNat 128 a⟩) (.scalar ⟨.i32, true, BitVec.ofNat 128 16⟩) =
      .ok (.scalar ⟨.i32, false, BitVec.ofNat 128 (a / 65536)⟩) := by
  rw [evalBinOpComp_eq]
  have ha128 : (BitVec.ofNat 128 a).toNat = a := Nat.mod_eq_of_lt (Nat.lt_trans ha (by decide))
  have h16 : Nat.mod (BitVec.ofNat 128 16).toNat IntWidth.i32.bitWidth = 16 := by decide
  have hdiv : Nat.shiftRight a 16 = a / 65536 := Nat.shiftRight_eq_div_pow a 16
  rw [evalBinOp_shr_unsigned_signed_rhs_eq .i32 .i32 (by rw [ha128]; exact ha) (by decide)]
  rw [ha128, h16, hdiv]

private theorem evalEqComp_u16_0 (n : Nat) (hn : n < 65536) :
    evalBinOpComp .eq (.scalar ⟨.i16, false, BitVec.ofNat 128 n⟩) (.scalar ⟨.i16, false, BitVec.ofNat 128 0⟩) =
      .ok (.bool (decide (n = 0))) := by
  rw [evalBinOpComp_eq]
  have hn128 : (BitVec.ofNat 128 n).toNat = n := Nat.mod_eq_of_lt (Nat.lt_trans hn (by decide))
  rw [(evalBinOp_cmp_eq .i16 false (BitVec.ofNat 128 n) (BitVec.ofNat 128 0)).1]
  have hd1 : decodeScalar ⟨.i16, false, BitVec.ofNat 128 n⟩ = Int.ofNat n := by
    unfold decodeScalar
    rw [truncateBits_of_toNat_lt (by rw [hn128]; exact hn)]
    dsimp only; rw [hn128]; rfl
  have hd0 : decodeScalar ⟨.i16, false, BitVec.ofNat 128 0⟩ = Int.ofNat 0 := by decide
  rw [hd1, hd0]
  cases hq : decide (n = 0) with
  | true =>
    have hz : n = 0 := of_decide_eq_true hq
    rw [hz]; rfl
  | false =>
    have hnz : n ≠ 0 := of_decide_eq_false hq
    have hneq : (Int.ofNat n == Int.ofNat 0) = false := by
      cases h : (Int.ofNat n == Int.ofNat 0) with
      | false => rfl
      | true => exact absurd (Int.ofNat.inj (beq_iff_eq.mp h)) hnz
    rw [hneq]

private theorem symRunSteps_step_executes {body : Body} :
    ∀ {k : Nat} {s s' : SymState},
      symRunSteps body k s = .step s' →
      ∀ {out : Val} (env : SymEnv),
        Executes body (s'.toState env) out →
        Executes body (s.toState env) out
  | 0, _, _, h, _, _, hRest => by cases h; exact hRest
  | _ + 1, s, _, h, _, env, hRest => by
    rw [symRunSteps_succ] at h
    cases hStep : symStep body s with
    | step _ =>
      rw [hStep] at h
      exact Executes.next (symStep_step hStep env) (symRunSteps_step_executes h env hRest)
    | ret _ => rw [hStep] at h; cases h
    | stuck => rw [hStep] at h; cases h

private theorem executes_to_execState {body : Body} {s : State} {v : Val}
    (h : Executes body s v) :
    ∃ k, execState (bodyProg body) k s (fun o => o = .returned ⟨v, ⟨[]⟩⟩) := by
  induction h with
  | ret hdone =>
    exact ⟨1, by unfold execState execOutcomeState execStepOutcome; rw [execStepPred_succ_iff, hdone]⟩
  | next hstep _ ih =>
    obtain ⟨k, hk⟩ := ih
    exact ⟨k + 1, by
      unfold execState execOutcomeState execStepOutcome at hk ⊢
      rw [execStepPred_succ_iff, hstep]
      exact hk⟩

private theorem hBodyAdm : BodyStaticAdmitted Captured.program Captured.body_0 = true := rfl

private theorem hNoCall : bodyHasAnyCall Captured.body_0 = false := rfl

private def csumEnv (hc m m' : BitVec 16) : SymEnv
  | 0 => Spec.u16Val hc
  | 1 => Spec.u16Val m
  | _ => Spec.u16Val m'

private theorem u16_truncComp (x : BitVec 16) :
    truncateBitsComp .i16 (BitVec.ofNat 128 x.toNat) = BitVec.ofNat 128 x.toNat := by
  rw [truncateBitsComp_eq]; exact u16_trunc x

private theorem u32_truncComp_const (n : Nat) (hn : n < 65536) :
    truncateBitsComp .i32 (BitVec.ofNat 128 n) = BitVec.ofNat 128 n := by
  rw [truncateBitsComp_eq]
  apply truncateBits_of_toNat_lt
  have h128 : (BitVec.ofNat 128 n).toNat = n := Nat.mod_eq_of_lt (Nat.lt_trans hn (by decide))
  rw [h128]; exact Nat.lt_trans hn (by decide)

private theorem u16_truncComp_0 :
    truncateBitsComp .i16 (BitVec.ofNat 128 0) = BitVec.ofNat 128 0 := by
  rw [truncateBitsComp_eq]
  exact truncateBits_of_toNat_lt (by decide)

private def sumNatFn (hc m m' : BitVec 16) : Nat :=
  (65535 - hc.toNat) + (65535 - m.toNat) + m'.toNat

private def f1NatFn (hc m m' : BitVec 16) : Nat :=
  sumNatFn hc m m' % 65536 + sumNatFn hc m m' / 65536

private def f2NatFn (hc m m' : BitVec 16) : Nat :=
  f1NatFn hc m m' % 65536 + f1NatFn hc m m' / 65536

private def rawNatFn (hc m m' : BitVec 16) : Nat :=
  65535 - f2NatFn hc m m'

private theorem symScalar_eval_lit (env : SymEnv) (sv : ScalarVal) :
    (SymScalar.lit sv).eval env = ⟨sv.width, sv.signed, truncateBitsComp sv.width sv.bits⟩ := rfl

private theorem symScalar_eval_var (env : SymEnv) (id : Nat) (w : IntWidth) (s : Bool)
    {sv : ScalarVal} (hEnv : env id = .scalar sv) :
    (SymScalar.var id w s).eval env = ⟨w, s, truncateBitsComp w sv.bits⟩ := by
  dsimp only [SymScalar.eval]; rw [hEnv]

private theorem symScalar_eval_unOp (env : SymEnv) (op : UnOp) (arg : SymScalar)
    {av sv : ScalarVal}
    (hArg : arg.eval env = av)
    (hOp : evalUnOpComp op (.scalar av) = .ok (.scalar sv)) :
    (SymScalar.unOp op arg).eval env = sv := by
  dsimp only [SymScalar.eval]; rw [hArg, hOp]

private theorem symScalar_eval_cast (env : SymEnv) (dstW : IntWidth) (dstS : Bool) (src : SymScalar)
    {av sv : ScalarVal}
    (hSrc : src.eval env = av)
    (hOp : evalIntToIntCastComp (.scalar av) (.int dstW dstS) = .ok (.scalar sv)) :
    (SymScalar.cast dstW dstS src).eval env = sv := by
  dsimp only [SymScalar.eval]; rw [hSrc, hOp]

private theorem symScalar_eval_binOp (env : SymEnv) (op : BinOp) (l r : SymScalar)
    {lv rv sv : ScalarVal}
    (hL : l.eval env = lv)
    (hR : r.eval env = rv)
    (hOp : evalBinOpComp op (.scalar lv) (.scalar rv) = .ok (.scalar sv)) :
    (SymScalar.binOp op l r).eval env = sv := by
  dsimp only [SymScalar.eval]; rw [hL, hR, hOp]

private theorem symScalar_eval_shift (env : SymEnv) (op : BinOp) (l r : SymScalar)
    {lv rv sv : ScalarVal}
    (hL : l.eval env = lv)
    (hR : r.eval env = rv)
    (hOp : evalBinOpComp op (.scalar lv) (.scalar rv) = .ok (.scalar sv)) :
    (SymScalar.shift op l r).eval env = sv := by
  dsimp only [SymScalar.eval]; rw [hL, hR, hOp]

private theorem symBool_eval_cmp (env : SymEnv) (op : BinOp) (l r : SymScalar)
    {lv rv : ScalarVal} {b : Bool}
    (hL : l.eval env = lv)
    (hR : r.eval env = rv)
    (hOp : evalBinOpComp op (.scalar lv) (.scalar rv) = .ok (.bool b)) :
    (SymBool.cmp op l r).eval env = b := by
  dsimp only [SymBool.eval]; rw [hL, hR, hOp]

private theorem symBool_eval_not (env : SymEnv) (b : SymBool) :
    (SymBool.not b).eval env = !(b.eval env) := rfl

private theorem symVal_eval_scalar (env : SymEnv) (s : SymScalar) :
    (SymVal.scalar s).eval env = .scalar (s.eval env) := rfl

private theorem symSum_eval (hc m m' : BitVec 16) :
    symSum.eval (csumEnv hc m m') = ⟨.i32, false, BitVec.ofNat 128 (sumNatFn hc m m')⟩ := by
  have hhc := hc.isLt; have hm := m.isLt; have hm' := m'.isLt
  have hV0 : (SymScalar.var 0 .i16 false).eval (csumEnv hc m m') = ⟨.i16, false, BitVec.ofNat 128 hc.toNat⟩ := by
    rw [symScalar_eval_var (csumEnv hc m m') 0 .i16 false rfl, u16_truncComp hc]
  have hV1 : (SymScalar.var 1 .i16 false).eval (csumEnv hc m m') = ⟨.i16, false, BitVec.ofNat 128 m.toNat⟩ := by
    rw [symScalar_eval_var (csumEnv hc m m') 1 .i16 false rfl, u16_truncComp m]
  have hV2 : (SymScalar.var 2 .i16 false).eval (csumEnv hc m m') = ⟨.i16, false, BitVec.ofNat 128 m'.toNat⟩ := by
    rw [symScalar_eval_var (csumEnv hc m m') 2 .i16 false rfl, u16_truncComp m']
  have hNot0 := symScalar_eval_unOp (csumEnv hc m m') .not _ hV0 (evalUnOpComp_not_u16 hc)
  have hNot1 := symScalar_eval_unOp (csumEnv hc m m') .not _ hV1 (evalUnOpComp_not_u16 m)
  have hC0 := symScalar_eval_cast (csumEnv hc m m') .i32 false _ hNot0 (evalCastComp_u16_u32 (65535 - hc.toNat) (by omega))
  have hC1 := symScalar_eval_cast (csumEnv hc m m') .i32 false _ hNot1 (evalCastComp_u16_u32 (65535 - m.toNat) (by omega))
  have hC2 := symScalar_eval_cast (csumEnv hc m m') .i32 false _ hV2 (evalCastComp_u16_u32 m'.toNat hm')
  have hAdd01 := symScalar_eval_binOp (csumEnv hc m m') .add _ _ hC0 hC1
    (evalAddComp_u32 (65535 - hc.toNat) (65535 - m.toNat) (by omega) (by omega) (by omega))
  exact symScalar_eval_binOp (csumEnv hc m m') .add _ _ hAdd01 hC2
    (evalAddComp_u32 ((65535 - hc.toNat) + (65535 - m.toNat)) m'.toNat (by omega) (by omega) (by omega))

private theorem symF1_eval (hc m m' : BitVec 16) :
    symF1.eval (csumEnv hc m m') = ⟨.i32, false, BitVec.ofNat 128 (f1NatFn hc m m')⟩ := by
  have hhc := hc.isLt; have hm := m.isLt; have hm' := m'.isLt
  have hSumLt : sumNatFn hc m m' < 2 ^ 32 := by dsimp only [sumNatFn]; omega
  have hLit65535 : (SymScalar.lit ⟨.i32, false, BitVec.ofNat 128 65535⟩).eval (csumEnv hc m m') =
      ⟨.i32, false, BitVec.ofNat 128 65535⟩ := by
    rw [symScalar_eval_lit, u32_truncComp_const 65535 (by decide)]
  have hLit16 : (SymScalar.lit ⟨.i32, true, BitVec.ofNat 128 16⟩).eval (csumEnv hc m m') =
      ⟨.i32, true, BitVec.ofNat 128 16⟩ := by
    rw [symScalar_eval_lit, u32_truncComp_const 16 (by decide)]
  have hLo := symScalar_eval_binOp (csumEnv hc m m') .bitAnd _ _ (symSum_eval hc m m') hLit65535
    (evalAndComp_u32_65535 (sumNatFn hc m m') hSumLt)
  have hHi := symScalar_eval_shift (csumEnv hc m m') .shr _ _ (symSum_eval hc m m') hLit16
    (evalShrComp_u32_16 (sumNatFn hc m m') hSumLt)
  exact symScalar_eval_binOp (csumEnv hc m m') .add _ _ hLo hHi
    (evalAddComp_u32 (sumNatFn hc m m' % 65536) (sumNatFn hc m m' / 65536)
      (by omega) (by omega) (by omega))

private theorem symF2_eval (hc m m' : BitVec 16) :
    symF2.eval (csumEnv hc m m') = ⟨.i32, false, BitVec.ofNat 128 (f2NatFn hc m m')⟩ := by
  have hhc := hc.isLt; have hm := m.isLt; have hm' := m'.isLt
  have hF1Lt : f1NatFn hc m m' < 2 ^ 32 := by dsimp only [f1NatFn, sumNatFn]; omega
  have hLit65535 : (SymScalar.lit ⟨.i32, false, BitVec.ofNat 128 65535⟩).eval (csumEnv hc m m') =
      ⟨.i32, false, BitVec.ofNat 128 65535⟩ := by
    rw [symScalar_eval_lit, u32_truncComp_const 65535 (by decide)]
  have hLit16 : (SymScalar.lit ⟨.i32, true, BitVec.ofNat 128 16⟩).eval (csumEnv hc m m') =
      ⟨.i32, true, BitVec.ofNat 128 16⟩ := by
    rw [symScalar_eval_lit, u32_truncComp_const 16 (by decide)]
  have hLo := symScalar_eval_binOp (csumEnv hc m m') .bitAnd _ _ (symF1_eval hc m m') hLit65535
    (evalAndComp_u32_65535 (f1NatFn hc m m') hF1Lt)
  have hHi := symScalar_eval_shift (csumEnv hc m m') .shr _ _ (symF1_eval hc m m') hLit16
    (evalShrComp_u32_16 (f1NatFn hc m m') hF1Lt)
  exact symScalar_eval_binOp (csumEnv hc m m') .add _ _ hLo hHi
    (evalAddComp_u32 (f1NatFn hc m m' % 65536) (f1NatFn hc m m' / 65536)
      (by omega) (by omega) (by omega))

private theorem symRaw_eval (hc m m' : BitVec 16) :
    symRaw.eval (csumEnv hc m m') = ⟨.i16, false, BitVec.ofNat 128 (rawNatFn hc m m')⟩ := by
  have ⟨hf2_lt, _⟩ := rfc1624_fold_eq hc m m'
  have hCast := symScalar_eval_cast (csumEnv hc m m') .i16 false _ (symF2_eval hc m m')
    (evalCastComp_u32_u16 (f2NatFn hc m m') hf2_lt)
  have hf2_16 : (BitVec.ofNat 16 (f2NatFn hc m m')).toNat = f2NatFn hc m m' := Nat.mod_eq_of_lt hf2_lt
  have hNot := evalUnOpComp_not_u16 (BitVec.ofNat 16 (f2NatFn hc m m'))
  rw [hf2_16] at hNot
  exact symScalar_eval_unOp (csumEnv hc m m') .not _ hCast hNot

private theorem symCond_eval (hc m m' : BitVec 16) :
    symCond.eval (csumEnv hc m m') = decide (rawNatFn hc m m' = 0) := by
  have hRawLt : rawNatFn hc m m' < 65536 := by dsimp only [rawNatFn]; omega
  have hLit0 : (SymScalar.lit ⟨.i16, false, BitVec.ofNat 128 0⟩).eval (csumEnv hc m m') =
      ⟨.i16, false, BitVec.ofNat 128 0⟩ := by
    rw [symScalar_eval_lit, u16_truncComp_0]
  exact symBool_eval_cmp (csumEnv hc m m') .eq _ _ (symRaw_eval hc m m') hLit0
    (evalEqComp_u16_0 (rawNatFn hc m m') hRawLt)

private theorem entryArgs_eval (hc m m' : BitVec 16) :
    entryArgs.map (SymVal.eval (csumEnv hc m m')) = [Spec.u16Val hc, Spec.u16Val m, Spec.u16Val m'] := by
  have hTruncHc := u16_truncComp hc
  have hTruncM := u16_truncComp m
  have hTruncM' := u16_truncComp m'
  have hEnv0 : csumEnv hc m m' 0 = Spec.u16Val hc := rfl
  have hEnv1 : csumEnv hc m m' 1 = Spec.u16Val m := rfl
  have hEnv2 : csumEnv hc m m' 2 = Spec.u16Val m' := rfl
  dsimp only [entryArgs, List.map, SymVal.eval, SymScalar.eval]
  rw [hEnv0, hEnv1, hEnv2]
  dsimp only [Spec.u16Val]
  rw [hTruncHc, hTruncM, hTruncM']

private theorem valid_entry_args (hc m m' : BitVec 16) :
    ValidEntryArgs Captured.body_0 [Spec.u16Val hc, Spec.u16Val m, Spec.u16Val m'] := by
  change (checkVal (Spec.u16Val hc) (.int .i16 false) &&
    (checkVal (Spec.u16Val m) (.int .i16 false) &&
    (checkVal (Spec.u16Val m') (.int .i16 false) && true))) = true
  rw [u16_checkVal hc, u16_checkVal m, u16_checkVal m']; rfl

private theorem totalCorrectness : Spec.csumUpdateCorrect Captured.program := by
  intro hc m m'
  have hArgs := entryArgs_eval hc m m'
  have hValid := valid_entry_args hc m m'
  have ⟨res, hMem, hResEv, hExec70⟩ := symRunPaths_sound rfl hChunk4 (csumEnv hc m m') rfl
  have hExec57 := symRunSteps_step_executes hChunk3 (csumEnv hc m m') hExec70
  have hExec29 := symRunSteps_step_executes hChunk2 (csumEnv hc m m') hExec57
  have hExec0 := symRunSteps_step_executes hChunk1 (csumEnv hc m m') hExec29
  have hExec : Executes Captured.body_0
      (mkState 0 0 (initLocalsLoop Captured.body_0 [Spec.u16Val hc, Spec.u16Val m, Spec.u16Val m'] 0 Captured.body_0.locals))
      (res.2.eval (csumEnv hc m m')) := by
    rw [← hArgs, ← symEntry_toState]
    exact hExec0
  have ⟨_, hmath⟩ := rfc1624_fold_eq hc m m'
  have hRawEv := symRaw_eval hc m m'
  have hCondEv := symCond_eval hc m m'
  have hExecExpected : Executes Captured.body_0
      (mkState 0 0 (initLocalsLoop Captured.body_0 [Spec.u16Val hc, Spec.u16Val m, Spec.u16Val m'] 0 Captured.body_0.locals))
      (Spec.u16Val (BitVec.ofNat 16 (Spec.expectedCsumNat hc.toNat m.toNat m'.toNat))) := by
    cases hMem with
    | head _ =>
      rw [hCondEv] at hResEv
      have hRaw0 : rawNatFn hc m m' = 0 := of_decide_eq_true hResEv
      have hExp : Spec.expectedCsumNat hc.toNat m.toNat m'.toNat = 65535 := by
        rw [← hmath]; exact ite_eq_left hRaw0
      rw [hExp]
      unfold Spec.u16Val
      have h65535 : (BitVec.ofNat 16 65535).toNat = 65535 := Nat.mod_eq_of_lt (by decide)
      rw [h65535]
      exact hExec
    | tail _ hTail =>
      cases hTail with
      | head _ =>
        rw [symBool_eval_not, hCondEv] at hResEv
        have hRawNz : rawNatFn hc m m' ≠ 0 := by
          intro hz; rw [decide_eq_true hz] at hResEv; cases hResEv
        have hExp : Spec.expectedCsumNat hc.toNat m.toNat m'.toNat = rawNatFn hc m m' := by
          rw [← hmath]; exact ite_eq_right hRawNz
        have hraw_lt : rawNatFn hc m m' < 65536 := by dsimp only [rawNatFn]; omega
        have hraw16 : (BitVec.ofNat 16 (rawNatFn hc m m')).toNat = rawNatFn hc m m' := Nat.mod_eq_of_lt hraw_lt
        rw [symVal_eval_scalar, hRawEv] at hExec
        rw [hExp]
        unfold Spec.u16Val
        rw [hraw16]
        exact hExec
      | tail _ hNil => cases hNil
  exact Anneal.MirWp.MarkerCrate.total_of_executes (p := Captured.program) (defId := 0) rfl hBodyAdm hValid hExecExpected hNoCall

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
        change (checkVal v0 (.int .i16 false) && false) = true at valid
        cases hv0 : checkVal v0 (.int .i16 false) <;> (rw [hv0] at valid; cases valid)
      | cons v1 r2 =>
        cases r2 with
        | nil =>
          change (checkVal v0 (.int .i16 false) && (checkVal v1 (.int .i16 false) && false)) = true at valid
          cases hv0 : checkVal v0 (.int .i16 false) <;> cases hv1 : checkVal v1 (.int .i16 false) <;>
            (rw [hv0, hv1] at valid; cases valid)
        | cons v2 r3 =>
          cases r3 with
          | nil =>
            change (checkVal v0 (.int .i16 false) &&
              (checkVal v1 (.int .i16 false) &&
              (checkVal v2 (.int .i16 false) && true))) = true at valid
            cases hv0 : checkVal v0 (.int .i16 false) with
            | false => rw [hv0] at valid; cases valid
            | true =>
              cases hv1 : checkVal v1 (.int .i16 false) with
              | false => rw [hv0, hv1] at valid; cases valid
              | true =>
                cases hv2 : checkVal v2 (.int .i16 false) with
                | false => rw [hv0, hv1, hv2] at valid; cases valid
                | true =>
                  obtain ⟨hc, rfl⟩ := scalar_i16_of_checkVal v0 hv0
                  obtain ⟨m, rfl⟩ := scalar_i16_of_checkVal v1 hv1
                  obtain ⟨m', rfl⟩ := scalar_i16_of_checkVal v2 hv2
                  exact (totalCorrectness hc m m').1.1
          | cons _ _ =>
            change (checkVal v0 (.int .i16 false) &&
              (checkVal v1 (.int .i16 false) &&
              (checkVal v2 (.int .i16 false) && false))) = true at valid
            cases hv0 : checkVal v0 (.int .i16 false) <;>
              cases hv1 : checkVal v1 (.int .i16 false) <;>
              cases hv2 : checkVal v2 (.int .i16 false) <;>
              (rw [hv0, hv1, hv2] at valid; cases valid)
  | succ id => cases found

end Proof
