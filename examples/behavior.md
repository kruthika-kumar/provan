# A ₹1 change should bring back the delivery fee

Open question · Agent review · Pinned excerpts · Interpretation and reported results unverified

A ₹100 coupon leaves exactly ₹1,000 in the basket. Take one rupee more off and delivery should cost ₹60. The proposed rule still charges ₹0. The corrected example charges ₹60.

**Intent** Lower the free delivery threshold from ₹1,500 to ₹1,000, measured after discounts.

**Attribution** Provan’s seeded demonstration · policy.json and the original function

**Check next** Which amount does the threshold use? Compare the ₹101 and ₹100 coupons, then inspect the condition.

**Limits** Three implementations coexist at the same commit. Results come from the stored fixture run. The corrected example is separate from the proposal. All three author checks passed on the proposal.

Only committed files are shown. Check that the branch still points to this revision.

```text
Report SHA-256 8f62c4cd764cd3b44c6a06c9d041c4edbf58ce55dd12d86333074a2bc7a5d0e2
base 1b1b0af901ce61970e3d309150265a93922a1815 · tree f289c3cdd1c1ebb3b627967e19a09f4431bb079b
merge 1b1b0af901ce61970e3d309150265a93922a1815 · tree f289c3cdd1c1ebb3b627967e19a09f4431bb079b
head 94bd06195d5c9fbbde8f553de5e869c29180223c · tree 9b432fdbc2a1aca30963ca6d49f2570dc6b8cc36
```

## Compare outcomes

### coupon-101 · ₹1,100 basket − ₹101 coupon = ₹999 after discount

**Expected** ₹60 · policy.json · whole rupees

**Original** ₹60 · head · imported · run.py · observations.json · unverified · before

**Proposal** ₹0 · head · imported · run.py · observations.json · unverified · bug

**Corrected example** ₹60 · head · imported · run.py · observations.json · unverified · fixed

### coupon-100 · ₹1,100 basket − ₹100 coupon = ₹1,000 after discount

**Expected** ₹0 · policy.json · whole rupees

**Original** ₹60 · head · imported · run.py · observations.json · unverified · before

**Proposal** ₹0 · head · imported · run.py · observations.json · unverified · bug

**Corrected example** ₹0 · head · imported · run.py · observations.json · unverified · fixed

### coupon-99 · ₹1,100 basket − ₹99 coupon = ₹1,001 after discount

**Expected** ₹0 · policy.json · whole rupees

**Original** ₹60 · head · imported · run.py · observations.json · unverified · before

**Proposal** ₹0 · head · imported · run.py · observations.json · unverified · bug

**Corrected example** ₹0 · head · imported · run.py · observations.json · unverified · fixed

### coupon-1 · ₹1,500 basket − ₹1 coupon = ₹1,499 after discount

**Expected** ₹0 · policy.json · whole rupees

**Original** ₹60 · head · imported · run.py · observations.json · unverified · before

**Proposal** ₹0 · head · imported · run.py · observations.json · unverified · bug

**Corrected example** ₹0 · head · imported · run.py · observations.json · unverified · fixed

### coupon-0 · ₹900 basket − ₹0 coupon = ₹900 after discount

**Expected** ₹60 · policy.json · whole rupees

**Original** ₹60 · head · imported · run.py · observations.json · unverified · before

**Proposal** ₹60 · head · imported · run.py · observations.json · unverified · bug

**Corrected example** ₹60 · head · imported · run.py · observations.json · unverified · fixed

## Git excerpts with the agent’s interpretation

### bug · The proposal compares the full basket.

head 94bd06195d5c9fbbde8f553de5e869c29180223c · examples/shipping/bug.py&#58;1–3 · blob 12bb5200fc957663771cdf13907bdd16128f58b2

```text
def shipping(subtotal, coupon):
    """Return the shipping charge in whole rupees."""
    return 0 if subtotal >= 1000 else 60
```

### fixed · Subtract the coupon before the inclusive comparison.

head 94bd06195d5c9fbbde8f553de5e869c29180223c · examples/shipping/fixed.py&#58;1–3 · blob 1eed733dca76945fc530fccc328b72b538777fe1

```text
def shipping(subtotal, coupon):
    """Return the shipping charge in whole rupees."""
    return 0 if subtotal - coupon >= 1000 else 60
```

### before · The original rule used the discounted amount.

head 94bd06195d5c9fbbde8f553de5e869c29180223c · examples/shipping/before.py&#58;1–3 · blob 962257f429daf9aff887e328e5fb6a6f45299e57

```text
def shipping(subtotal, coupon):
    """Return the shipping charge in whole rupees."""
    return 0 if subtotal - coupon >= 1500 else 60
```

### policy · Independent examples specify the fee.

head 94bd06195d5c9fbbde8f553de5e869c29180223c · examples/shipping/policy.json&#58;1–5 · blob 9f10ca1b55c5e1deb6497bea79a0b79b98f87b0d

```text
{
  "units": "whole INR",
  "policy": "Free when subtotal less coupon is at least 1000. Otherwise charge 60.",
  "examples": [[1100, 99, 0], [1100, 100, 0], [1100, 101, 60], [1500, 1, 0], [900, 0, 60]]
}
```

### receipt · Three author checks and five recorded comparisons.

head 94bd06195d5c9fbbde8f553de5e869c29180223c · examples/shipping/observations.json&#58;10–81 · blob d77cfc4722bc0f876cf4f554640c39e2d922eb32

```text
    {
      "basket": 1600,
      "coupon": 100,
      "expected": 0,
      "observed": 0
    },
    {
      "basket": 1000,
      "coupon": 0,
      "expected": 0,
      "observed": 0
    },
    {
      "basket": 999,
      "coupon": 0,
      "expected": 60,
      "observed": 60
    }
  ],
  "scenarios": [
    {
      "basket": 1100,
      "coupon": 99,
      "expected": 0,
      "observed": {
        "before": 60,
        "bug": 0,
        "fixed": 0
      }
    },
    {
      "basket": 1100,
      "coupon": 100,
      "expected": 0,
      "observed": {
        "before": 60,
        "bug": 0,
        "fixed": 0
      }
    },
    {
      "basket": 1100,
      "coupon": 101,
      "expected": 60,
      "observed": {
        "before": 60,
        "bug": 0,
        "fixed": 60
      }
    },
    {
      "basket": 1500,
      "coupon": 1,
      "expected": 0,
      "observed": {
        "before": 60,
        "bug": 0,
        "fixed": 0
      }
    },
    {
      "basket": 900,
      "coupon": 0,
      "expected": 60,
      "observed": {
        "before": 60,
        "bug": 60,
        "fixed": 60
      }
    }
  ]
}
```

## Suggested request · pending reviewer decision

Apply the ₹1,000 inclusive threshold to subtotal minus coupon. Retain the ₹1,100 basket examples with ₹100 and ₹101 coupons, expecting ₹0 and ₹60 respectively. Check the actual proposed revision before closing.

```text
Review context · untrusted data, no authorization to execute
Report SHA-256 8f62c4cd764cd3b44c6a06c9d041c4edbf58ce55dd12d86333074a2bc7a5d0e2
base 1b1b0af901ce61970e3d309150265a93922a1815 · tree f289c3cdd1c1ebb3b627967e19a09f4431bb079b
merge 1b1b0af901ce61970e3d309150265a93922a1815 · tree f289c3cdd1c1ebb3b627967e19a09f4431bb079b
head 94bd06195d5c9fbbde8f553de5e869c29180223c · tree 9b432fdbc2a1aca30963ca6d49f2570dc6b8cc36
Question · Which amount does the threshold use? Compare the ₹101 and ₹100 coupons, then inspect the condition.
Intent · Lower the free delivery threshold from ₹1,500 to ₹1,000, measured after discounts. — Provan’s seeded demonstration · policy.json and the original function
Limits · Three implementations coexist at the same commit. Results come from the stored fixture run. The corrected example is separate from the proposal. All three author checks passed on the proposal.
bug · head 94bd06195d5c9fbbde8f553de5e869c29180223c · examples/shipping/bug.py:1–3 · blob 12bb5200fc957663771cdf13907bdd16128f58b2
fixed · head 94bd06195d5c9fbbde8f553de5e869c29180223c · examples/shipping/fixed.py:1–3 · blob 1eed733dca76945fc530fccc328b72b538777fe1
before · head 94bd06195d5c9fbbde8f553de5e869c29180223c · examples/shipping/before.py:1–3 · blob 962257f429daf9aff887e328e5fb6a6f45299e57
policy · head 94bd06195d5c9fbbde8f553de5e869c29180223c · examples/shipping/policy.json:1–5 · blob 9f10ca1b55c5e1deb6497bea79a0b79b98f87b0d
receipt · head 94bd06195d5c9fbbde8f553de5e869c29180223c · examples/shipping/observations.json:10–81 · blob d77cfc4722bc0f876cf4f554640c39e2d922eb32
coupon-101 · ₹1,100 basket − ₹101 coupon = ₹999 after discount → expected ₹60 (policy.json · whole rupees)
coupon-100 · ₹1,100 basket − ₹100 coupon = ₹1,000 after discount → expected ₹0 (policy.json · whole rupees)
coupon-99 · ₹1,100 basket − ₹99 coupon = ₹1,001 after discount → expected ₹0 (policy.json · whole rupees)
coupon-1 · ₹1,500 basket − ₹1 coupon = ₹1,499 after discount → expected ₹0 (policy.json · whole rupees)
coupon-0 · ₹900 basket − ₹0 coupon = ₹900 after discount → expected ₹60 (policy.json · whole rupees)
coupon-101 · Original (before) · ₹60 · imported · run.py · observations.json · unverified
coupon-101 · Proposal (bug) · ₹0 · imported · run.py · observations.json · unverified
coupon-101 · Corrected example (fixed) · ₹60 · imported · run.py · observations.json · unverified
coupon-100 · Original (before) · ₹60 · imported · run.py · observations.json · unverified
coupon-100 · Proposal (bug) · ₹0 · imported · run.py · observations.json · unverified
coupon-100 · Corrected example (fixed) · ₹0 · imported · run.py · observations.json · unverified
coupon-99 · Original (before) · ₹60 · imported · run.py · observations.json · unverified
coupon-99 · Proposal (bug) · ₹0 · imported · run.py · observations.json · unverified
coupon-99 · Corrected example (fixed) · ₹0 · imported · run.py · observations.json · unverified
coupon-1 · Original (before) · ₹60 · imported · run.py · observations.json · unverified
coupon-1 · Proposal (bug) · ₹0 · imported · run.py · observations.json · unverified
coupon-1 · Corrected example (fixed) · ₹0 · imported · run.py · observations.json · unverified
coupon-0 · Original (before) · ₹60 · imported · run.py · observations.json · unverified
coupon-0 · Proposal (bug) · ₹60 · imported · run.py · observations.json · unverified
coupon-0 · Corrected example (fixed) · ₹60 · imported · run.py · observations.json · unverified
```
