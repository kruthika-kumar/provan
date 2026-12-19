# Reported value matches the original expectation · selected case only, execution unverified

Recheck · Agent review · Pinned excerpts · Interpretation and reported results unverified

Selected case · below · Expected ₹60 · Latest report ₹60 · Execution unverified

**Intent** Charge ₹60 below ₹1,000 after discounts. At ₹1,000 delivery is free.

**Attribution** The delivery policy measures what the customer pays.

**Agent interpretation · unverified**

The fee now follows the discounted total

The fixture reports ₹60 at ₹999 and free delivery at ₹1,000. The correction subtracts the coupon before checking the threshold.

**Limits** Controlled example. Each reported value comes from the stored fixture for this function. No new run on these demo commits.

Only committed files are shown. Check that the branch still points to this revision.

```text
Report SHA-256 5cb08164fca617070a97b1efacdbf07ac0433d9c51d69719dcf9ffd0f0eb6c94
base 7bae950bea8297d40dd34d27c97935f5d2895fd1 · tree ac34dedb74ed2b1f20752ce4248e471d31534625
merge 7bae950bea8297d40dd34d27c97935f5d2895fd1 · tree ac34dedb74ed2b1f20752ce4248e471d31534625
head 45351caf9709e0ad9439e7841281337e17113a76 · tree 79c2cc6fe68b2fee1b34878c1c29a27471a9cec6
Original report ea2cc03204cabf781c6f0e9953f93eadd6b6b710791ea87f4fa668c24538a777
Provided handoff 15daa748ba370b747a51207d90ced132e3cf71e66ba7ae9713eb98335a8ed314
```

## Recheck

Reported value matches the original expectation · selected case only, execution unverified

Does the fee change when a coupon takes the total below ₹1,000?

**Requested**

```text
Calculate delivery after coupons. Add regression checks for ₹999 and ₹1,000. Keep the original fee rule and verify the lower amount costs ₹60.
```

### Original · 7bae950bea8297d40dd34d27c97935f5d2895fd1

### below · ₹1,100 less ₹101

**Expected** ₹60 · Delivery policy, whole rupees

**Test** shipping/run.py 9dcf434abcdb515e5ea14ca334b20e8a998d6f64facf495d6b47d732e337b82d

**Setup** Stored example · whole INR

**original** ₹0 · head · imported · Shipping fixture · unverified · charge

### Latest · 45351caf9709e0ad9439e7841281337e17113a76

### below · ₹1,100 less ₹101

**Expected** ₹60 · Delivery policy, whole rupees

**Test** shipping/run.py 9dcf434abcdb515e5ea14ca334b20e8a998d6f64facf495d6b47d732e337b82d

**Setup** Stored example · whole INR

**correction** ₹60 · head · imported · Shipping fixture · unverified · charge

## Compare outcomes

### below · ₹1,100 less ₹101

**Expected** ₹60 · Delivery policy, whole rupees

**Test** shipping/run.py 9dcf434abcdb515e5ea14ca334b20e8a998d6f64facf495d6b47d732e337b82d

**Setup** Stored example · whole INR

**correction** ₹60 · head · imported · Shipping fixture · unverified · charge

### threshold · ₹1,100 less ₹100

**Expected** ₹0 · Delivery policy, whole rupees

**Test** shipping/run.py 9dcf434abcdb515e5ea14ca334b20e8a998d6f64facf495d6b47d732e337b82d

**Setup** Stored example · whole INR

**correction** ₹0 · head · imported · Shipping fixture · unverified · charge

### above · ₹1,100 less ₹99

**Expected** ₹0 · Delivery policy, whole rupees

**Test** shipping/run.py 9dcf434abcdb515e5ea14ca334b20e8a998d6f64facf495d6b47d732e337b82d

**Setup** Stored example · whole INR

**correction** ₹0 · head · imported · Shipping fixture · unverified · charge

## Git excerpts with the agent’s interpretation

### charge · Which total sets the delivery fee?

head 45351caf9709e0ad9439e7841281337e17113a76 · delivery.py&#58;1–3 · blob 1eed733dca76945fc530fccc328b72b538777fe1

```text
def shipping(subtotal, coupon):
    """Return the shipping charge in whole rupees."""
    return 0 if subtotal - coupon >= 1000 else 60
```

### rule · The threshold applies after the coupon.

head 45351caf9709e0ad9439e7841281337e17113a76 · policy.json&#58;1–5 · blob 9f10ca1b55c5e1deb6497bea79a0b79b98f87b0d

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
