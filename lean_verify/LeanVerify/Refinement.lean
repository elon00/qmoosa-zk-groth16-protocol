import LeanVerify.Correctness
namespace LeanVerify
def qmoosa_zk_groth16_protocolInit : ContractState :=
  { owner := 1, pendingOwner := 2, locked := 1, totalSupply := 0, senderBalance := 0 }
example : (qmoosa_zk_groth16_protocolMint qmoosa_zk_groth16_protocolInit 2 (2 * qmoosa_zk_groth16_protocolUnitCostWei)).isSome = true := by decide
example : qmoosa_zk_groth16_protocolMint { qmoosa_zk_groth16_protocolInit with locked := 2 } 1 qmoosa_zk_groth16_protocolUnitCostWei = none := by decide
example : qmoosa_zk_groth16_protocolAcceptOwner qmoosa_zk_groth16_protocolInit 0 = none := by decide
end LeanVerify
