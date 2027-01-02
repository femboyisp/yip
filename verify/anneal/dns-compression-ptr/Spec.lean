module
prelude
public import Init.Data.BitVec.Basic
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def u8Val (x : BitVec 8) : Val :=
  .scalar ⟨.i8, false, BitVec.ofNat 128 x.toNat⟩

def u16Val (x : BitVec 16) : Val :=
  .scalar ⟨.i16, false, BitVec.ofNat 128 x.toNat⟩

/-- Mathematical RFC 1035 §4.1.4 compression pointer target:
    - Tag bits `hi ≥ 192` (`0b11xxxxxx`),
    - Jump budget `jumps < 16`,
    - Base-256 14-bit offset `ptr = (hi % 64) * 256 + lo`,
    - Outside the 12-byte DNS header (`12 ≤ ptr`),
    - Strictly backward (`ptr < pos`, guaranteeing termination without cycles).
    Returns `ptr` when all four conditions hold, else `0`. -/
def expectedTargetNat (hi lo pos jumps : Nat) : Nat :=
  let ptr := (hi % 64) * 256 + lo
  if 192 ≤ hi ∧ jumps < 16 ∧ 12 ≤ ptr ∧ ptr < pos then ptr else 0

def expectedReturn (hi lo : BitVec 8) (pos : BitVec 16) (jumps : BitVec 8) : TerminalOut :=
  .returned ⟨u16Val (BitVec.ofNat 16 (expectedTargetNat hi.toNat lo.toNat pos.toNat jumps.toNat)), ⟨[]⟩⟩

noncomputable def compressionTargetCorrect (program : Program) : Prop :=
  let entry := entryProgForBody program 0
  ∀ (hi lo : BitVec 8) (pos : BitVec 16) (jumps : BitVec 8),
    let call : Query := { args := [u8Val hi, u8Val lo, u16Val pos, u8Val jumps] }
    SatisfiesPost entry call (fun outcome => outcome = expectedReturn hi lo pos jumps) ∧
      (¬ Diverges entry call) ∧ Behavior entry call (expectedReturn hi lo pos jumps)

noncomputable def specs : Specs := ⟨fun _ _ => True, compressionTargetCorrect⟩

end Spec

end
