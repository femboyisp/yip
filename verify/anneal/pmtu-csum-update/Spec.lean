module
prelude
public import Init.Data.BitVec.Basic
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def u16Val (x : BitVec 16) : Val :=
  .scalar ⟨.i16, false, BitVec.ofNat 128 x.toNat⟩

/-- Pure modular RFC 1624 Equation 3 one's-complement checksum update:
    `HC' = ~(~HC + ~m + m')` in `Z / 65535 Z`, normalizing `-0` (`0x0000`) to `0xFFFF`.
    Stated purely via modular arithmetic modulo `65535` without bit-shifts or masks. -/
def expectedCsumNat (oldCsum oldVal newVal : Nat) : Nat :=
  let sum := (65535 - oldCsum) + (65535 - oldVal) + newVal
  let rem := sum % 65535
  if rem = 0 then 65535 else 65535 - rem

def expectedReturn (oldCsum oldVal newVal : BitVec 16) : TerminalOut :=
  .returned ⟨u16Val (BitVec.ofNat 16 (expectedCsumNat oldCsum.toNat oldVal.toNat newVal.toNat)), ⟨[]⟩⟩

noncomputable def csumUpdateCorrect (program : Program) : Prop :=
  let entry := entryProgForBody program 0
  ∀ (oldCsum oldVal newVal : BitVec 16),
    let call : Query := { args := [u16Val oldCsum, u16Val oldVal, u16Val newVal] }
    SatisfiesPost entry call (fun outcome => outcome = expectedReturn oldCsum oldVal newVal) ∧
      (¬ Diverges entry call) ∧ Behavior entry call (expectedReturn oldCsum oldVal newVal)

noncomputable def specs : Specs := ⟨fun _ _ => True, csumUpdateCorrect⟩

end Spec

end
