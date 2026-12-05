import Mathlib

/-!
# The aggregator's heap sort

`LeanSphincsAggregator.claimsFor` sorts its claims in place with a heap sort
(`src/aggregators/LeanSphincsAggregator.sol`):

```solidity
for (uint256 i = count / 2; i > 0; --i) _siftDown(claims, i - 1, count);
for (uint256 end = count - 1; end > 0; --end) {
    (claims[0], claims[end]) = (claims[end], claims[0]);
    _siftDown(claims, 0, end);
}

function _siftDown(Claim[] memory claims, uint256 parent, uint256 end) private pure {
    for (uint256 child = 2 * parent + 1; child < end; child = 2 * parent + 1) {
        if (child + 1 < end && _less(claims[child], claims[child + 1])) ++child;
        if (!_less(claims[parent], claims[child])) return;
        (claims[parent], claims[child]) = (claims[child], claims[parent]);
        parent = child;
    }
}
```

This file transcribes that algorithm and proves, for every length: the result is a
rearrangement of the input (`sort_rearr`) in non-decreasing order (`sort_sorted`), so it does
not depend on the order the claims arrived in (`sort_canonical`).

The array is a function from indices; the algorithm only touches indices below the length.
The transcription is by hand: nothing here is derived from the Solidity source or bytecode.
-/

namespace LeanSphincs.HeapSort

variable {α : Type}

/-- `(a[i], a[j]) = (a[j], a[i])`. -/
def swap (f : ℕ → α) (i j : ℕ) : ℕ → α := f ∘ Equiv.swap i j

/-! ## Rearrangement -/

/-- `g` is `f` with the values at indices below `n` permuted. -/
def Rearr (n : ℕ) (f g : ℕ → α) : Prop :=
  ∃ σ : Equiv.Perm ℕ, (∀ i, n ≤ i → σ i = i) ∧ g = f ∘ σ

theorem Rearr.refl (n : ℕ) (f : ℕ → α) : Rearr n f f := ⟨Equiv.refl ℕ, fun _ _ => rfl, rfl⟩

theorem Rearr.trans {n : ℕ} {f g h : ℕ → α} (h₁ : Rearr n f g) (h₂ : Rearr n g h) :
    Rearr n f h := by
  obtain ⟨σ, hσ, rfl⟩ := h₁
  obtain ⟨τ, hτ, rfl⟩ := h₂
  exact ⟨τ.trans σ, fun i hi => by simp [hτ i hi, hσ i hi], rfl⟩

theorem Rearr.mono {n m : ℕ} {f g : ℕ → α} (h : Rearr n f g) (hnm : n ≤ m) : Rearr m f g := by
  obtain ⟨σ, hσ, rfl⟩ := h
  exact ⟨σ, fun i hi => hσ i (le_trans hnm hi), rfl⟩

theorem rearr_swap {n i j : ℕ} (f : ℕ → α) (hi : i < n) (hj : j < n) : Rearr n f (swap f i j) :=
  ⟨Equiv.swap i j, fun k hk => Equiv.swap_apply_of_ne_of_ne (by omega) (by omega), rfl⟩

/-- A rearrangement below `n` leaves the indices from `n` on alone. -/
theorem Rearr.apply_ge {n : ℕ} {f g : ℕ → α} (h : Rearr n f g) {i : ℕ} (hi : n ≤ i) :
    g i = f i := by
  obtain ⟨σ, hσ, rfl⟩ := h
  simp [hσ i hi]

/-- A rearrangement below `n` moves each index below `n` to one below `n`. -/
theorem Rearr.exists_lt {n : ℕ} {f g : ℕ → α} (h : Rearr n f g) {i : ℕ} (hi : i < n) :
    ∃ k, k < n ∧ g i = f k := by
  obtain ⟨σ, hσ, rfl⟩ := h
  refine ⟨σ i, ?_, rfl⟩
  by_contra hk
  have := hσ (σ i) (by omega)
  have := σ.injective this
  omega

variable [LinearOrder α]

/-- `_siftDown(claims, parent, end)`: the larger child is `2 parent + 2` when it exists and
is greater than `2 parent + 1`. -/
def siftDown (f : ℕ → α) (parent stop : ℕ) : ℕ → α :=
  if _h : 2 * parent + 1 < stop then
    if 2 * parent + 2 < stop ∧ f (2 * parent + 1) < f (2 * parent + 2) then
      if f parent < f (2 * parent + 2) then
        siftDown (swap f parent (2 * parent + 2)) (2 * parent + 2) stop
      else f
    else
      if f parent < f (2 * parent + 1) then
        siftDown (swap f parent (2 * parent + 1)) (2 * parent + 1) stop
      else f
  else f
termination_by stop - parent
decreasing_by all_goals omega

/-- The first loop, from index `k - 1` down to 0. -/
def build (n : ℕ) : ℕ → (ℕ → α) → ℕ → α
  | 0, f => f
  | k + 1, f => build n k (siftDown f k n)

/-- The second loop, from `end = m` down to 1. -/
def extract : ℕ → (ℕ → α) → ℕ → α
  | 0, f => f
  | m + 1, f => extract m (siftDown (swap f 0 (m + 1)) 0 (m + 1))

/-- The whole sort of `claims[0 .. n)`. -/
def sort (n : ℕ) (f : ℕ → α) : ℕ → α := extract (n - 1) (build n (n / 2) f)

/-! ## The sort rearranges -/

theorem siftDown_rearr (f : ℕ → α) (parent stop : ℕ) : Rearr stop f (siftDown f parent stop) := by
  fun_induction siftDown f parent stop with
  | case1 f parent h hc hlt ih =>
    exact (rearr_swap f (by omega) (by omega)).trans ih
  | case2 f parent h hc hlt => exact Rearr.refl _ _
  | case3 f parent h hc hlt ih =>
    exact (rearr_swap f (by omega) (by omega)).trans ih
  | case4 f parent h hc hlt => exact Rearr.refl _ _
  | case5 f parent h => exact Rearr.refl _ _

theorem build_rearr (n k : ℕ) (f : ℕ → α) : Rearr n f (build n k f) := by
  induction k generalizing f with
  | zero => exact Rearr.refl _ _
  | succ k ih => exact (siftDown_rearr f k n).trans (ih _)

theorem extract_rearr (n m : ℕ) (f : ℕ → α) (hm : m < n) : Rearr n f (extract m f) := by
  induction m generalizing f with
  | zero => exact Rearr.refl _ _
  | succ m ih =>
    exact ((rearr_swap f (by omega) hm).trans
      ((siftDown_rearr _ 0 (m + 1)).mono (by omega))).trans (ih _ (by omega))

/-- **The sort rearranges.** -/
theorem sort_rearr (n : ℕ) (f : ℕ → α) : Rearr n f (sort n f) := by
  rcases Nat.eq_zero_or_pos n with rfl | hn
  · exact Rearr.refl _ _
  · exact (build_rearr n (n / 2) f).trans (extract_rearr n (n - 1) _ (by omega))

/-! ## The heap -/

omit [LinearOrder α] in
theorem swap_apply (f : ℕ → α) (i j x : ℕ) :
    swap f i j x = if x = i then f j else if x = j then f i else f x := by
  unfold swap
  simp only [Function.comp_apply, Equiv.swap_apply_def]
  split_ifs <;> rfl

/-- Node `i` is not below its children, among indices below `stop`. -/
def HeapAt (f : ℕ → α) (stop i : ℕ) : Prop :=
  (2 * i + 1 < stop → f (2 * i + 1) ≤ f i) ∧ (2 * i + 2 < stop → f (2 * i + 2) ≤ f i)

/-- Every node from `lo` on is a heap node. -/
def Heap (f : ℕ → α) (stop lo : ℕ) : Prop := ∀ i, lo ≤ i → HeapAt f stop i

/-- A heap from `lo` on except at node `k`, whose children are still not above its parent. -/
def HeapExcept (f : ℕ → α) (stop lo k : ℕ) : Prop :=
  (∀ i, lo ≤ i → i ≠ k → HeapAt f stop i) ∧
    ∀ i, lo ≤ i → (2 * i + 1 = k ∨ 2 * i + 2 = k) →
      (2 * k + 1 < stop → f (2 * k + 1) ≤ f i) ∧ (2 * k + 2 < stop → f (2 * k + 2) ≤ f i)

/-- Swapping node `k` with its greatest child `c` moves the exception to `c`. -/
theorem heapExcept_swap {f : ℕ → α} {stop lo k c : ℕ} (h : HeapExcept f stop lo k)
    (hlo : lo ≤ k) (hc : c = 2 * k + 1 ∨ c = 2 * k + 2) (hcs : c < stop) (hlt : f k < f c)
    (hmax : (2 * k + 1 < stop → f (2 * k + 1) ≤ f c) ∧ (2 * k + 2 < stop → f (2 * k + 2) ≤ f c)) :
    HeapExcept (swap f k c) stop lo c := by
  have hck : c ≠ k := by omega
  refine ⟨fun i hi hic => ?_, fun i hi hchild => ?_⟩
  · by_cases hik : i = k
    · subst hik
      constructor
      · intro h1
        rw [swap_apply, swap_apply, if_pos rfl, if_neg (by omega)]
        split_ifs with h2
        · exact le_of_lt hlt
        · exact hmax.1 h1
      · intro h2
        rw [swap_apply, swap_apply, if_pos rfl, if_neg (by omega)]
        split_ifs with h3
        · exact le_of_lt hlt
        · exact hmax.2 h2
    · have hi' := h.1 i hi hik
      constructor
      · intro h1
        simp only [swap_apply, if_neg hik, if_neg hic]
        split_ifs with h2 h3
        · rcases hc with rfl | rfl
          · exact (h.2 i hi (Or.inl h2)).1 hcs
          · exact (h.2 i hi (Or.inl h2)).2 hcs
        · exact absurd (by omega : i = k) hik
        · exact hi'.1 h1
      · intro h1
        simp only [swap_apply, if_neg hik, if_neg hic]
        split_ifs with h2 h3
        · rcases hc with rfl | rfl
          · exact (h.2 i hi (Or.inr h2)).1 hcs
          · exact (h.2 i hi (Or.inr h2)).2 hcs
        · exact absurd (by omega : i = k) hik
        · exact hi'.2 h1
  · have hik : i = k := by omega
    subst hik
    have hcAt := h.1 c (by omega) hck
    constructor
    · intro h1
      rw [swap_apply, swap_apply, if_neg (by omega), if_neg (by omega), if_pos rfl]
      exact hcAt.1 h1
    · intro h2
      rw [swap_apply, swap_apply, if_neg (by omega), if_neg (by omega), if_pos rfl]
      exact hcAt.2 h2

/-- `_siftDown` at the exception restores the heap. -/
theorem siftDown_heap (f : ℕ → α) (k stop lo : ℕ) (h : HeapExcept f stop lo k) (hlo : lo ≤ k) :
    Heap (siftDown f k stop) stop lo := by
  fun_induction siftDown f k stop with
  | case1 f k hs hc hlt ih =>
    exact ih (heapExcept_swap h hlo (Or.inr rfl) hc.1 hlt ⟨fun _ => le_of_lt hc.2, fun _ => le_rfl⟩)
      (by omega)
  | case2 f k hs hc hlt =>
    intro i hi
    by_cases hik : i = k
    · subst hik
      exact ⟨fun _ => le_trans (le_of_lt hc.2) (not_lt.mp hlt), fun _ => not_lt.mp hlt⟩
    · exact h.1 i hi hik
  | case3 f k hs hc hlt ih =>
    refine ih (heapExcept_swap h hlo (Or.inl rfl) hs hlt ⟨fun _ => le_rfl, fun h2 => ?_⟩) (by omega)
    exact not_lt.mp (fun hlt2 => hc ⟨h2, hlt2⟩)
  | case4 f k hs hc hlt =>
    intro i hi
    by_cases hik : i = k
    · subst hik
      refine ⟨fun _ => not_lt.mp hlt, fun h2 => ?_⟩
      exact le_trans (not_lt.mp (fun hlt2 => hc ⟨h2, hlt2⟩)) (not_lt.mp hlt)
    · exact h.1 i hi hik
  | case5 f k hs =>
    intro i hi
    by_cases hik : i = k
    · subst hik
      exact ⟨fun h1 => absurd h1 hs, fun h2 => absurd (by omega) hs⟩
    · exact h.1 i hi hik

/-- The first loop builds a heap. -/
theorem build_heap (n k : ℕ) (f : ℕ → α) (h : Heap f n k) : Heap (build n k f) n 0 := by
  induction k generalizing f with
  | zero => exact h
  | succ k ih =>
    refine ih _ (siftDown_heap f k n k ⟨fun i hi hik => h i (by omega), fun i hi hchild => ?_⟩
      le_rfl)
    omega

/-- In a heap, the root is the greatest. -/
theorem heap_root_max {f : ℕ → α} {stop : ℕ} (h : Heap f stop 0) :
    ∀ i, i < stop → f i ≤ f 0 := by
  intro i
  induction i using Nat.strong_induction_on with
  | _ i ih =>
    intro hi
    rcases Nat.eq_zero_or_pos i with rfl | hpos
    · exact le_rfl
    · have hp := h ((i - 1) / 2) (Nat.zero_le _)
      have hpi := ih ((i - 1) / 2) (by omega) (by omega)
      rcases Nat.even_or_odd i with ⟨m, hm⟩ | ⟨m, hm⟩
      · have h2 := hp.2 (by omega)
        rw [show 2 * ((i - 1) / 2) + 2 = i by omega] at h2
        exact le_trans h2 hpi
      · have h1 := hp.1 (by omega)
        rw [show 2 * ((i - 1) / 2) + 1 = i by omega] at h1
        exact le_trans h1 hpi

/-! ## The sort sorts -/

/-- What the second loop keeps before taking the root out to index `m`: `[0, m]` is a heap,
`(m, n)` is sorted, and nothing in `[0, m]` is above anything in `(m, n)`. -/
def Inv (n m : ℕ) (f : ℕ → α) : Prop :=
  Heap f (m + 1) 0 ∧ (∀ i j, m < i → i ≤ j → j < n → f i ≤ f j) ∧
    ∀ i j, i ≤ m → m < j → j < n → f i ≤ f j

/-- One step of the second loop keeps the invariant. -/
theorem inv_step {n m : ℕ} {f : ℕ → α} (h : Inv n (m + 1) f) :
    Inv n m (siftDown (swap f 0 (m + 1)) 0 (m + 1)) := by
  obtain ⟨hheap, hsorted, hsplit⟩ := h
  have hroot := heap_root_max hheap
  have hre := siftDown_rearr (swap f 0 (m + 1)) 0 (m + 1)
  -- the swapped array, value by value
  have hs0 : swap f 0 (m + 1) 0 = f (m + 1) := by simp [swap_apply]
  have hsm : swap f 0 (m + 1) (m + 1) = f 0 := by simp [swap_apply]
  have hsx : ∀ x, x ≠ 0 → x ≠ m + 1 → swap f 0 (m + 1) x = f x := by
    intro x h0 h1; simp [swap_apply, h0, h1]
  -- every value now below `m + 1` was at or below the old root
  have hle : ∀ k, k < m + 1 → swap f 0 (m + 1) k ≤ f 0 := by
    intro k hk
    rcases Nat.eq_zero_or_pos k with rfl | hpos
    · rw [hs0]; exact hroot (m + 1) (by omega)
    · rw [hsx k (by omega) (by omega)]; exact hroot k (by omega)
  refine ⟨?_, ?_, ?_⟩
  · refine siftDown_heap _ 0 (m + 1) 0 ⟨fun i _ hi0 => ?_, fun i _ hchild => by omega⟩ le_rfl
    have hi := hheap i (Nat.zero_le _)
    constructor
    · intro h1
      rw [hsx _ (by omega) (by omega), hsx i hi0 (by omega)]; exact hi.1 (by omega)
    · intro h2
      rw [hsx _ (by omega) (by omega), hsx i hi0 (by omega)]; exact hi.2 (by omega)
  · intro i j hi hij hj
    rw [hre.apply_ge (by omega), hre.apply_ge (by omega)]
    rcases Nat.lt_or_ge (m + 1) i with hgt | hle'
    · rw [hsx i (by omega) (by omega), hsx j (by omega) (by omega)]
      exact hsorted i j hgt hij hj
    · have him : i = m + 1 := by omega
      subst him
      rcases Nat.lt_or_ge (m + 1) j with hgt | hle''
      · rw [hsm, hsx j (by omega) (by omega)]
        exact hsplit 0 j (by omega) hgt hj
      · have : j = m + 1 := by omega
        subst this; exact le_rfl
  · intro i j hi hj hjn
    obtain ⟨k, hk, hik⟩ := hre.exists_lt (show i < m + 1 by omega)
    rw [hik, hre.apply_ge (by omega)]
    rcases Nat.lt_or_ge (m + 1) j with hgt | hle'
    · rw [hsx j (by omega) (by omega)]
      rcases Nat.eq_zero_or_pos k with rfl | hpos
      · rw [hs0]; exact hsplit (m + 1) j le_rfl hgt hjn
      · rw [hsx k (by omega) (by omega)]; exact hsplit k j (by omega) hgt hjn
    · have : j = m + 1 := by omega
      subst this
      rw [hsm]; exact hle k hk

/-- The second loop ends sorted. -/
theorem extract_sorted {n : ℕ} (m : ℕ) (f : ℕ → α) (h : Inv n m f) (hm : m < n) :
    ∀ i j, i ≤ j → j < n → extract m f i ≤ extract m f j := by
  induction m generalizing f with
  | zero =>
    intro i j hij hj
    obtain ⟨-, hsorted, hsplit⟩ := h
    rcases Nat.eq_zero_or_pos i with rfl | hpos
    · rcases Nat.eq_zero_or_pos j with rfl | hjpos
      · exact le_rfl
      · exact hsplit 0 j le_rfl hjpos hj
    · exact hsorted i j hpos hij hj
  | succ m ih => exact ih _ (inv_step h) (by omega)

/-- **The sort sorts.** `sort n f` is non-decreasing on `[0, n)`. -/
theorem sort_sorted (n : ℕ) (f : ℕ → α) : ∀ i j, i ≤ j → j < n → sort n f i ≤ sort n f j := by
  rcases Nat.eq_zero_or_pos n with rfl | hn
  · intro i j _ hj; omega
  · refine extract_sorted (n - 1) _ ⟨?_, fun i j hi hij hj => by omega, fun i j hi hj hjn => by omega⟩
      (by omega)
    rw [show n - 1 + 1 = n by omega]
    exact build_heap n (n / 2) f (fun i hi => ⟨fun h1 => by omega, fun h2 => by omega⟩)

/-! ## As lists -/

/-- `claims[0 .. n)` as a list. -/
def toList (n : ℕ) (f : ℕ → α) : List α := (List.range n).map f

omit [LinearOrder α] in
theorem Rearr.perm {n : ℕ} {f g : ℕ → α} (h : Rearr n f g) : (toList n g).Perm (toList n f) := by
  obtain ⟨σ, hσ, rfl⟩ := h
  have hlt : ∀ i, i < n → σ i < n := by
    intro i hi
    by_contra hk
    have := σ.injective (hσ (σ i) (by omega))
    omega
  have hperm : ((List.range n).map σ).Perm (List.range n) := by
    apply (List.perm_ext_iff_of_nodup
      ((List.nodup_range).map σ.injective) List.nodup_range).2
    intro x
    simp only [List.mem_map, List.mem_range]
    constructor
    · rintro ⟨i, hi, rfl⟩; exact hlt i hi
    · intro hx
      refine ⟨σ.symm x, ?_, by simp⟩
      by_contra hk
      have := hσ (σ.symm x) (by omega)
      simp at this
      omega
  unfold toList
  rw [← List.map_map]
  exact hperm.map f

/-- **The sorted claims are a permutation of the claims.** -/
theorem sort_perm (n : ℕ) (f : ℕ → α) : (toList n (sort n f)).Perm (toList n f) :=
  (sort_rearr n f).perm

/-- **The sorted claims are in non-decreasing order.** -/
theorem sort_pairwise (n : ℕ) (f : ℕ → α) : (toList n (sort n f)).Pairwise (· ≤ ·) := by
  unfold toList
  rw [List.pairwise_map]
  exact (List.pairwise_lt_range).imp_of_mem fun {a b} _ hb hab =>
    sort_sorted n f a b (le_of_lt hab) (List.mem_range.mp hb)

/-- **The result does not depend on the order of the input.** Two batches holding the same
claims, in any order, sort to the same list. -/
theorem sort_canonical (n : ℕ) (f g : ℕ → α) (h : (toList n f).Perm (toList n g)) :
    toList n (sort n f) = toList n (sort n g) :=
  List.Perm.eq_of_pairwise' (sort_pairwise n f) (sort_pairwise n g)
    ((sort_perm n f).trans (h.trans (sort_perm n g).symm))

/-! ## The claims' order

`_less(a, b)` is `a.publicKey == b.publicKey ? a.digest < b.digest : a.publicKey < b.publicKey`:
the strict lexicographic order on `(publicKey, digest)`, which is the order above for
`α := ℕ ×ₗ ℕ`. -/

theorem less_iff_lex (a b : ℕ × ℕ) :
    (if a.1 = b.1 then a.2 < b.2 else a.1 < b.1) ↔ toLex a < toLex b := by
  rw [Prod.Lex.lt_iff]
  by_cases h : a.1 = b.1 <;> simp [h]

end LeanSphincs.HeapSort
