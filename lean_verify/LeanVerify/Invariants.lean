import LeanVerify.Transitions
namespace LeanVerify
def qmoosa_zk_groth16_protocolSupplySafe (st : ContractState) : Prop :=
  st.totalSupply <= qmoosa_zk_groth16_protocolMaxCap ∧ st.senderBalance <= st.totalSupply
end LeanVerify
