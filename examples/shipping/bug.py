def shipping(subtotal, coupon):
    """Return the shipping charge in whole rupees."""
    return 0 if subtotal >= 1000 else 60
