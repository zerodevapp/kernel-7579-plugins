import LeanSphincs

/-!
Every theorem the README lists, and the axioms each depends on. `scripts/gates.sh` fails unless
all of them are Lean's three standard axioms.
-/

open LeanSphincs

#print axioms LifecycleProofs.onInstall_success
#print axioms LifecycleProofs.replaceKey_success
#print axioms LifecycleProofs.onUninstall_success
#print axioms LifecycleProofs.views_keep_state
#print axioms ValidatorProofs.validateUserOp_result
#print axioms ValidatorProofs.validateUserOp_zero
#print axioms ValidatorProofs.validateUserOp_keepsStorage
#print axioms ValidatorProofs.isValidSignatureWithSender_result
#print axioms ValidatorProofs.isValidSignatureWithSender_magic
#print axioms SignerLifecycleProofs.onInstall_success
#print axioms SignerLifecycleProofs.replaceKey_success
#print axioms SignerLifecycleProofs.onUninstall_success
#print axioms SignerProofs.checkUserOpSignature_result
#print axioms SignerProofs.checkUserOpSignature_zero
#print axioms SignerProofs.checkUserOpSignature_keepsStorage
#print axioms SignerProofs.checkSignature_result
#print axioms SignerProofs.checkSignature_magic
#print axioms VerifierProofs.verify_eq_spec
#print axioms HeapSort.sort_rearr
#print axioms HeapSort.sort_sorted
#print axioms HeapSort.sort_perm
#print axioms HeapSort.sort_pairwise
#print axioms HeapSort.sort_canonical
#print axioms Authorization.aggregated
#print axioms Authorization.direct
