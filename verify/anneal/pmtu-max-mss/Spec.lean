module
prelude
public import Init.Data.BitVec.Basic
public import Trusted.MirSemantics

@[expose] public section

namespace Spec

open Trusted.MirAst Trusted.MirSemantics

def u16Val (x : BitVec 16) : Val :=
  .scalar ⟨.i16, false, BitVec.ofNat 128 x.toNat⟩

def expectedMssNat (mtu : Nat) (isIpv6 : Bool) : Nat :=
  if isIpv6 then
    if mtu - 60 ≤ 1220 then 1220 else mtu - 60
  else
    if mtu - 40 ≤ 536 then 536 else mtu - 40

def expectedReturn (mtu : BitVec 16) (isIpv6 : Bool) (cm : CallerMemory) : TerminalOut :=
  .returned ⟨u16Val (BitVec.ofNat 16 (expectedMssNat mtu.toNat isIpv6)), cm⟩

def maxMssPost (p : Program) : Prop :=
  match Trusted.MirSemantics.getElem? p.bodies 0 with
  | none => False
  | some body =>
    ∀ (mtu : BitVec 16) (isIpv6 : Bool) (cm : CallerMemory),
      let q : Query := { args := [u16Val mtu, .bool isIpv6], callerMem := cm }
      ValidEntryArgsV2 body q →
      BehaviorV2 (entryProgForBody p 0) q (expectedReturn mtu isIpv6 cm)

def specs : SpecsV2 := ⟨fun _ _ => True, maxMssPost⟩

end Spec

end
