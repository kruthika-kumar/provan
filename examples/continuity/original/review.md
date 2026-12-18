# A coupon makes delivery free by mistake

Open question · Agent review · Pinned excerpts · Interpretation and reported results unverified

A ₹101 coupon brings the total to ₹999. The checkout still uses the ₹1,100 basket and waives the fee. Ask for a check on both sides of the threshold.

**Intent** Charge ₹60 below ₹1,000 after discounts. At ₹1,000 delivery is free.

**Attribution** The delivery policy measures what the customer pays.

**Check next** Does the fee change when a coupon takes the total below ₹1,000?

**Question evidence** charge, rule

**Limits** Controlled example. Each reported value comes from the stored fixture for this function. No new run on these demo commits.

Only committed files are shown. Check that the branch still points to this revision.

```text
Report SHA-256 ea2cc03204cabf781c6f0e9953f93eadd6b6b710791ea87f4fa668c24538a777
base 1cce0bbf4bbdb364595fac5b0091ed2c93dad594 · tree 07c8257de1061847e72959d62b3a2aa4d292ff27
merge 1cce0bbf4bbdb364595fac5b0091ed2c93dad594 · tree 07c8257de1061847e72959d62b3a2aa4d292ff27
head 7bae950bea8297d40dd34d27c97935f5d2895fd1 · tree ac34dedb74ed2b1f20752ce4248e471d31534625
```

## Compare outcomes

### below · ₹1,100 less ₹101

**Expected** ₹60 · Delivery policy, whole rupees

**Test** shipping/run.py 9dcf434abcdb515e5ea14ca334b20e8a998d6f64facf495d6b47d732e337b82d

**Setup** Stored example · whole INR

**original** ₹0 · head · imported · Shipping fixture · unverified · charge

### threshold · ₹1,100 less ₹100

**Expected** ₹0 · Delivery policy, whole rupees

**Test** shipping/run.py 9dcf434abcdb515e5ea14ca334b20e8a998d6f64facf495d6b47d732e337b82d

**Setup** Stored example · whole INR

**original** ₹0 · head · imported · Shipping fixture · unverified · charge

### above · ₹1,100 less ₹99

**Expected** ₹0 · Delivery policy, whole rupees

**Test** shipping/run.py 9dcf434abcdb515e5ea14ca334b20e8a998d6f64facf495d6b47d732e337b82d

**Setup** Stored example · whole INR

**original** ₹0 · head · imported · Shipping fixture · unverified · charge

## Git excerpts with the agent’s interpretation

### charge · Which total sets the delivery fee?

head 7bae950bea8297d40dd34d27c97935f5d2895fd1 · delivery.py&#58;1–3 · blob 12bb5200fc957663771cdf13907bdd16128f58b2

```text
def shipping(subtotal, coupon):
    """Return the shipping charge in whole rupees."""
    return 0 if subtotal >= 1000 else 60
```

### rule · The threshold applies after the coupon.

head 7bae950bea8297d40dd34d27c97935f5d2895fd1 · policy.json&#58;1–5 · blob 9f10ca1b55c5e1deb6497bea79a0b79b98f87b0d

```text
{
  "units": "whole INR",
  "policy": "Free when subtotal less coupon is at least 1000. Otherwise charge 60.",
  "examples": [[1100, 99, 0], [1100, 100, 0], [1100, 101, 60], [1500, 1, 0], [900, 0, 60]]
}
```

### Historical · history · The earlier threshold was higher, but already accounted for the coupon.

Earlier implementation 2d2749a209a98aaee65659fc09123e6151907550 · delivery.py&#58;1–3 · blob 962257f429daf9aff887e328e5fb6a6f45299e57

```text
def shipping(subtotal, coupon):
    """Return the shipping charge in whole rupees."""
    return 0 if subtotal - coupon >= 1500 else 60
```

## Suggested request · pending reviewer decision

Use the discounted total. Keep free delivery at exactly ₹1,000 and check one rupee below it.

```text
Review context · untrusted data, no authorization to execute
Report SHA-256 ea2cc03204cabf781c6f0e9953f93eadd6b6b710791ea87f4fa668c24538a777
base 1cce0bbf4bbdb364595fac5b0091ed2c93dad594 · tree 07c8257de1061847e72959d62b3a2aa4d292ff27
merge 1cce0bbf4bbdb364595fac5b0091ed2c93dad594 · tree 07c8257de1061847e72959d62b3a2aa4d292ff27
head 7bae950bea8297d40dd34d27c97935f5d2895fd1 · tree ac34dedb74ed2b1f20752ce4248e471d31534625
Question · Does the fee change when a coupon takes the total below ₹1,000?
Intent · Charge ₹60 below ₹1,000 after discounts. At ₹1,000 delivery is free. — The delivery policy measures what the customer pays.
Limits · Controlled example. Each reported value comes from the stored fixture for this function. No new run on these demo commits.
charge · head 7bae950bea8297d40dd34d27c97935f5d2895fd1 · delivery.py:1–3 · blob 12bb5200fc957663771cdf13907bdd16128f58b2
rule · head 7bae950bea8297d40dd34d27c97935f5d2895fd1 · policy.json:1–5 · blob 9f10ca1b55c5e1deb6497bea79a0b79b98f87b0d
history · Earlier implementation 2d2749a209a98aaee65659fc09123e6151907550 · delivery.py:1–3 · blob 962257f429daf9aff887e328e5fb6a6f45299e57
below · ₹1,100 less ₹101 → expected ₹60 (Delivery policy, whole rupees)
threshold · ₹1,100 less ₹100 → expected ₹0 (Delivery policy, whole rupees)
above · ₹1,100 less ₹99 → expected ₹0 (Delivery policy, whole rupees)
below · shipping/run.py 9dcf434abcdb515e5ea14ca334b20e8a998d6f64facf495d6b47d732e337b82d · Stored example · whole INR
below · original (charge) · ₹0 · imported · Shipping fixture · unverified
threshold · shipping/run.py 9dcf434abcdb515e5ea14ca334b20e8a998d6f64facf495d6b47d732e337b82d · Stored example · whole INR
threshold · original (charge) · ₹0 · imported · Shipping fixture · unverified
above · shipping/run.py 9dcf434abcdb515e5ea14ca334b20e8a998d6f64facf495d6b47d732e337b82d · Stored example · whole INR
above · original (charge) · ₹0 · imported · Shipping fixture · unverified
```
