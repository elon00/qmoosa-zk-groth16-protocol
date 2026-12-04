-- Grounded in qmoosa-zk-groth16-protocol (contracts/core/BaseDappContract.sol, contracts/interfaces/IBaseDapp.sol, test/BaseDappContract.t.sol, scripts/rea_inspector.py)
namespace LeanVerify
def qmoosa_zk_groth16_protocolUnitCostWei : Nat := 100000
def qmoosa_zk_groth16_protocolMaxCap : Nat := 10000
def qmoosa_zk_groth16_protocolDecimals : Nat := 18
inductive QmoosaZkGroth16ProtocolErr where
  | ok | unauthorized | reentrancyDetected | zeroAddress | underpaid | capExceeded
  deriving Repr, DecidableEq
end LeanVerify
