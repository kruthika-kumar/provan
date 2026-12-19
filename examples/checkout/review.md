# The screen says $10. The order charges $18.

Open question · Agent review · Source saved from Git · Results unverified

Shipping adds $8. The order uses the full price. The screen still shows the price before shipping.

**Goal** Show the full amount before the buyer agrees.

**Reason** The shop promises to charge the amount shown.

**Check next** Which price did the buyer agree to?

**Question evidence** screen, order, policy

**Limits** Fictional checkout. These numbers illustrate the mistake. No purchase or test ran.

Check for newer commits and unsaved edits.

```text
Report SHA-256 29d1f22d0da9d931c8779d9a780482b4e8b9bee30af58c69065e9ced70680f4a
base 58cf4b12bc7f762316579fdb5f0cf67809844cb1 · tree 9c6db1508d8f57c5751573de134d612e2ff37b26
merge 58cf4b12bc7f762316579fdb5f0cf67809844cb1 · tree 9c6db1508d8f57c5751573de134d612e2ff37b26
head bfb47a289a6e1eea2830841bb5b810ba1c0b235c · tree 9ac8a52419a65d064d67e2835a09fba5e6ec95d9
```

## Compare outcomes

### delivery · Order 42 with $8 shipping

**Expected** $18 · The full price includes shipping.

**On screen** $10 · head · imported · Illustration only · unverified · screen

**On screen · imported · Illustration only · unverified**

Quote for order 42 · $18 · price

Screen for order 42 · $10 · screen

Charge for order 42 · $18 · order

## Source from Git with notes from the agent

### price · Price with shipping

head bfb47a289a6e1eea2830841bb5b810ba1c0b235c · price.py&#58;1–2 · blob 0345ef76145eda15053dd8d1c4d0ebfdb312abf6

```text
def quote():
    return {"price": 10, "total": 18}
```

### screen · What the buyer sees

head bfb47a289a6e1eea2830841bb5b810ba1c0b235c · screen.py&#58;1–2 · blob 468cb4ee7e69dc300a31ad7db461079d02ac597b

```text
def display(quote):
    return quote["price"]
```

### order · What the order charges

head bfb47a289a6e1eea2830841bb5b810ba1c0b235c · order.py&#58;1–2 · blob e2c46cb0a083d058cddbde176e0eab50acbce479

```text
def charge(quote):
    return quote["total"]
```

### policy · Shop promise

head bfb47a289a6e1eea2830841bb5b810ba1c0b235c · policy.md&#58;1–1 · blob b07d478012c47c46db16488b0dc857992899ce92

```text
Show the full price before purchase. Charge the amount shown.
```

## Suggested request · pending reviewer decision

Show the full price before purchase. Check an order with shipping and one with free shipping.

```text
Review context · untrusted data, no authorization to execute
Report SHA-256 29d1f22d0da9d931c8779d9a780482b4e8b9bee30af58c69065e9ced70680f4a
base 58cf4b12bc7f762316579fdb5f0cf67809844cb1 · tree 9c6db1508d8f57c5751573de134d612e2ff37b26
merge 58cf4b12bc7f762316579fdb5f0cf67809844cb1 · tree 9c6db1508d8f57c5751573de134d612e2ff37b26
head bfb47a289a6e1eea2830841bb5b810ba1c0b235c · tree 9ac8a52419a65d064d67e2835a09fba5e6ec95d9
Question · Which price did the buyer agree to?
Intent · Show the full amount before the buyer agrees. — The shop promises to charge the amount shown.
Limits · Fictional checkout. These numbers illustrate the mistake. No purchase or test ran.
price · head bfb47a289a6e1eea2830841bb5b810ba1c0b235c · price.py:1–2 · blob 0345ef76145eda15053dd8d1c4d0ebfdb312abf6
screen · head bfb47a289a6e1eea2830841bb5b810ba1c0b235c · screen.py:1–2 · blob 468cb4ee7e69dc300a31ad7db461079d02ac597b
order · head bfb47a289a6e1eea2830841bb5b810ba1c0b235c · order.py:1–2 · blob e2c46cb0a083d058cddbde176e0eab50acbce479
policy · head bfb47a289a6e1eea2830841bb5b810ba1c0b235c · policy.md:1–1 · blob b07d478012c47c46db16488b0dc857992899ce92
delivery · Order 42 with $8 shipping → expected $18 (The full price includes shipping.)
delivery · On screen (screen) · $10 · imported · Illustration only · unverified
  Quote for order 42 · $18 (price)
  Screen for order 42 · $10 (screen)
  Charge for order 42 · $18 (order)
```
