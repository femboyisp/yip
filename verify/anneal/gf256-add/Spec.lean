module
prelude
public import Init.Data.BitVec.Basic
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def u8Val (x : BitVec 8) : Val :=
  .scalar ⟨.i8, false, BitVec.ofNat 128 x.toNat⟩

def expectedReturn (a b : BitVec 8) : TerminalOut :=
  .returned ⟨u8Val (BitVec.xor a b), ⟨[]⟩⟩

noncomputable def gf256AddCorrect (program : Program) : Prop :=
  let entry := entryProgForBody program 0
  ∀ (a b : BitVec 8),
    let call : Query := { args := [u8Val a, u8Val b] }
    SatisfiesPost entry call (fun outcome => outcome = expectedReturn a b) ∧
      (¬ Diverges entry call) ∧ Behavior entry call (expectedReturn a b)

noncomputable def specs : Specs := ⟨fun _ _ => True, gf256AddCorrect⟩

end Spec

end
