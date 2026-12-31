module
prelude
public import Init.Data.BitVec.Basic
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def u64Val (x : BitVec 64) : Val :=
  .scalar ⟨.i64, false, BitVec.ofNat 128 x.toNat⟩

def expectedMask (counter : BitVec 64) : BitVec 64 :=
  BitVec.ofNat 64 (Nat.shiftLeft 1 (counter.toNat % 64))

def expectedReturn (counter : BitVec 64) : TerminalOut :=
  .returned ⟨u64Val (expectedMask counter), ⟨[]⟩⟩

noncomputable def bitMaskCorrect (program : Program) : Prop :=
  let entry := entryProgForBody program 0
  ∀ (counter : BitVec 64),
    let call : Query := { args := [u64Val counter] }
    SatisfiesPost entry call (fun outcome => outcome = expectedReturn counter) ∧
      (¬ Diverges entry call) ∧ Behavior entry call (expectedReturn counter)

noncomputable def specs : Specs := ⟨fun _ _ => True, bitMaskCorrect⟩

end Spec

end
